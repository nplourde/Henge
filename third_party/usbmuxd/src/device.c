/*
 * device.c
 *
 * Copyright (C) 2009 Hector Martin "marcan" <hector@marcansoft.com>
 * Copyright (C) 2014 Mikkel Kamstrup Erlandsen <mikkel.kamstrup@xamarin.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 or version 3.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

#define _DEFAULT_SOURCE
#define _BSD_SOURCE

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <sys/time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <unistd.h>

#include <libimobiledevice-glue/collection.h>
#include <libimobiledevice-glue/thread.h>

#include "device.h"
#include "client.h"
#include "preflight.h"
#include "usb.h"
#include "log.h"

int next_device_id;

#define DEV_MRU 65536

#define CONN_INBUF_SIZE		262144
#define CONN_OUTBUF_SIZE	65536

#define ACK_TIMEOUT 30

enum mux_protocol {
	MUX_PROTO_VERSION = 0,
	MUX_PROTO_CONTROL = 1,
	MUX_PROTO_SETUP = 2,
	MUX_PROTO_TCP = IPPROTO_TCP,
};

enum mux_dev_state {
	MUXDEV_INIT,	// sent version packet
	MUXDEV_ACTIVE,	// received version packet, active
	MUXDEV_DEAD		// dead
};

enum mux_conn_state {
	CONN_CONNECTING,	// SYN
	CONN_CONNECTED,		// SYN/SYNACK/ACK -> active
	CONN_REFUSED,		// RST received during SYN
	CONN_DYING,			// RST received
	CONN_DEAD			// being freed; used to prevent infinite recursion between client<->device freeing
};

struct mux_header
{
	uint32_t protocol;
	uint32_t length;
	uint32_t magic;
	uint16_t tx_seq;
	uint16_t rx_seq;
};

struct version_header
{
	uint32_t major;
	uint32_t minor;
	uint32_t padding;
};

struct mux_device;

#define CONN_ACK_PENDING 1

struct mux_connection
{
	struct mux_device *dev;
	struct mux_client *client;
	enum mux_conn_state state;
	uint16_t sport, dport;
	uint32_t tx_seq, tx_ack, tx_acked, tx_win;
	uint32_t rx_seq, rx_recvd, rx_ack, rx_win;
	uint32_t max_payload;
	uint32_t sendable;
	int flags;
	unsigned char *ib_buf;
	uint32_t ib_size;
	uint32_t ib_capacity;
	unsigned char *ob_buf;
	uint32_t ob_capacity;
	short events;
	uint64_t last_ack_time;

	/* mBoot: a tap of the payload that rides this connection, and a record of
	 * what the connection did when it stopped.
	 *
	 * Why: run 197 (2026-11-17) is the first attempt in which bytes flowed into
	 * the guest's asr - 425 MB on one connection, 834 MB written to the root
	 * volume underneath it - and then everything froze. Nothing in the log said
	 * where or why. The packet lines give sequence numbers and windows but no
	 * payload, so the guest's own ASR status text (12.5 KB of it came back on the
	 * same connection!) was only ever printed as 24 bytes of hex per transfer.
	 * Two more facts about this stack made the silence worse: it never
	 * retransmits, and it never looks at an inbound segment's sequence number, so
	 * a lost segment means a permanent hole that no amount of waiting closes -
	 * which is exactly the shape of the freeze, our last 98048 bytes unacked
	 * against a peer window of exactly 98048.
	 *
	 * So: every byte the device sends on a connection is appended to a file, and
	 * the last 256 KB we sent to it is kept in a sliding ring rewritten to another
	 * file, with an index line each time saying which sequence numbers the ring
	 * covers. The stall reporter prints one line every 10 seconds for a connection
	 * that has nothing sendable or has outstanding data the device has not
	 * ACKed, which turns "ASR timed out 10 minutes later" into a line with the
	 * sequence number and byte count in it. MBOOT_MUX_DUMP=<directory> turns it on;
	 * without it the tap is off and nothing is allocated. */
	FILE *mux_dump_from;      /* device -> host, appended in full */
	FILE *mux_dump_to;        /* host -> device, the sliding window rewritten whole */
	FILE *mux_dump_index;     /* what sequence the window starts at */
	unsigned char *mux_ring;
	uint32_t mux_ring_len, mux_ring_first_seq, mux_ring_next_seq, mux_ring_dropped;
	uint32_t mux_sent_total;
	uint32_t mux_seen_tx_seq, mux_seen_rx_ack;
	uint64_t mux_flushed_at, mux_stalled_since, mux_stalled_logged_at;

	/* mBoot: the one thing this stack is missing - a way to reopen a window the
	 * device has shut.
	 *
	 * Why: run 197 (2026-11-17) sent 425 MB of ASR payload into the guest and then
	 * froze for one hour fifty minutes. The numbers at the freeze were exactly:
	 * outstanding_unacked = 98048, peer_window = 98048, so sendable = 0. This stack
	 * only reads from the client when sendable > 0 (update_connection clears the
	 * client's POLLIN interest otherwise), and the device only speaks when it
	 * receives something, so neither side had a reason to move again - while
	 * underneath, the guest went on writing what it already had to the root volume
	 * for hours: its writes run from offset 4.13 GiB to 4.83 GiB across the whole
	 * rest of the log. A shut window here is permanent unless somebody asks. Real
	 * TCP asks; that is the persist zero-window probe. This stack has nothing of
	 * the kind, so ASR's send loop retried the same 131092-byte chunk ten times at
	 * 600 s each and the attempt died with "Sent 0 of 131092 bytes".
	 *
	 * Two ways to ask, in order of risk:
	 *   1. a bare ACK (len=0). It costs no sequence space and injects no byte, and
	 *      this protocol answers every segment it receives with an ACK - we do, and
	 *      the device plainly does (5733 ACK-only segments in run 197) - so the
	 *      reply carries the device's current window. If the window has opened, we
	 *      resume. MBOOT_MUX_KEEPALIVE_MS sets how often to ask, 5000 by default.
	 *   2. a persist probe carrying one byte of real payload, at tx_seq. The device
	 *      takes it and its ACK is the window update. Kept behind
	 *      MBOOT_MUX_PROBE_BYTES=1 because if the device silently drops data beyond
	 *      its announced window we would be one byte short in the stream, and ASR's
	 *      per-chunk SHA-1 would then fail for a reason that has nothing to do with
	 *      the image. Off until the bare ACK is shown not to work.
	 */
	uint64_t mux_shut_since;
	int mux_keepalives;
	uint32_t mux_probe_seq;
	unsigned char mux_probe_byte;
	int mux_probe_pending, mux_probes;

	/* mBoot: the shut-window test in device_ask_for_window() is a window test, not
	 * a progress test, and on a fast transfer it never stops being true: the tail of
	 * the stream is always a little past the peer's last announcement. The counters
	 * below are that function's own copy of "what did the peer credit the last time
	 * I looked", for the same reason mux_report_stall() keeps a copy - and what
	 * settled which one to believe is scripts/mux-shut-audit.py, run over runs
	 * 369/373/374. Every shut line on their SystemOS connection sits over a span of
	 * real traffic: run 374's "shut for 51s (peer_window=32256
	 * outstanding_unacked=32364)" spans 492 907 724 bytes of ack movement and
	 * 492 891 377 bytes of our payload, and the overhang at the moment of decision
	 * was 108 bytes. Asking in that state is noise. Probing in it - which is what
	 * three such asks lead to - is payload sent past the peer's announced window,
	 * and in runs 373 and 374 the guest answered that byte with a reset whose own
	 * reason string reads "handleMuxTCPInput I don't know why I'm here", 1 ms and
	 * 3 ms later; its install_splat then reported "host did not respond to file
	 * data request" because the connection carrying its file data had closed. */
	uint32_t mux_ask_seen_rx_ack, mux_ask_seen_tx_seq;
	int mux_ask_gated;

	/* mBoot: a repair buffer, and the record of what this side actually put on
	 * the wire.
	 *
	 * Run 201 is why the buffer exists. The ASR payload connection froze with 33024
	 * bytes unacknowledged and the device sent not one packet in the following 26
	 * minutes (1740 packets from it before the freeze, 0 after) while the rest of a
	 * 2 GiB payload sat behind those 33024 bytes. This stack kept no copy of them,
	 * so it could not offer them again, and the reading of the freeze was "a segment
	 * was missed; the device ACKs up to the hole forever and its window never
	 * opens". Runs 197 (98048 bytes), 199 (114688) and 201 (33024) all froze with
	 * the outstanding count exactly equal to the peer's announced window, which is
	 * the shape a hole was thought to have. So: hold what was sent in a ring keyed
	 * by TCP sequence number and resend from the first byte the device has not
	 * acknowledged.
	 *
	 * Run 210 (2026-11-17) showed what that resend was doing instead. The payload
	 * connection had reached 81.7% of 2149423013 bytes at about 60 MB/s, then
	 * showed the familiar state - peer_window=114688, outstanding_unacked=114688,
	 * sendable=0 - for 101 ms, and a repair replayed those 114688 bytes from
	 * rx_ack=1756207021. Twenty-five ms later the device reset the connection with
	 * its own reason attached, which is the first time this guest has ever said why
	 * it tore a session down:
	 *
	 *   handleMuxTCPInput th.th_seq = 1756207021, expected 1756321709
	 *
	 * and 1756321709 is tx_seq: the number one past every byte this host had ever
	 * sent on that connection. The device had taken all of it. Its ACK reports what
	 * its asr has finished consuming, not what its buffer holds, so "unacknowledged"
	 * on this peer counts bytes already taken, and a mux that insists the segment it
	 * is handed carry the number it expects cannot be shown them twice. Measuring
	 * 24207 packets of that payload settles it: window plus unacked sits at one
	 * value while data flows (the device's receive buffer, 131072 here) and equals
	 * the device's window when it goes quiet, and both readings put the device's
	 * expectation at tx_seq. There is no state this peer sits in where resending
	 * from rx_ack is correct: run 210 got a reset for it, and runs 197/201/203/208
	 * got silence for it, which is what had been read as the hole all along.
	 *
	 * What is kept: the ring, because the bytes are the evidence (the guest log
	 * recovered from the dump of connection 4->62078 is what found the err 79), and
	 * two counts that say what a connection's state means. rtx_holes counts sequence
	 * numbers this stack skipped, which is the only way a hole can come into
	 * existence on a link that carries our segments in order: device_repair_stream()
	 * retransmits only when it is non-zero, and otherwise asks for the window with
	 * one probe byte at tx_seq, the number a peer that took everything is waiting
	 * for. rtx_consumed counts bytes the device acknowledged while they were still
	 * in the ring - proof, per connection, that its ACK lags its taking.
	 * MBOOT_MUX_RTX_FORCE=1 restores the unconditional resend for experiments. */
	unsigned char *rtx_buf;
	uint32_t rtx_size;		/* ring size; 0 means retransmission is off */
	int rtx_ready;
	uint32_t rtx_first;		/* sequence of the oldest byte still held */
	uint32_t rtx_last;		/* one past the newest byte held */
	uint32_t rtx_dropped;	/* bytes forgotten because the ring filled up */
	uint32_t rtx_holes;		/* sequence numbers skipped: the holes there really are */
	uint32_t rtx_consumed;	/* bytes acknowledged while still held: the peer took them */
	uint64_t mux_repair_at;	/* when to try the next retransmission */
	uint64_t mux_repaired_at;	/* when the last retransmission went out */
	int mux_repairs;		/* retransmissions sent on this connection */
	uint32_t mux_refused;		/* resends skipped because there is no hole (rtx_holes) */
	uint32_t over_room;		/* bytes past the announced window handed out on a silent, shut connection */
	uint64_t mux_refused_logged_at;
	uint32_t mux_repair_ack;		/* rx_ack as of the last arming or resend: a repair
					   may only fire on an ACK that has not
					   moved since we last looked (run 257) */
	uint64_t mux_progress_logged_at;
	uint32_t rx_win_max;		/* largest window this device announced here */
	uint32_t rx_announced;		/* the window as last changed: the room that is ours to spend */
	uint32_t tx_spent;			/* bytes of payload spent against that announcement */
};

struct mux_device
{
	struct usb_device *usbdev;
	int id;
	enum mux_dev_state state;
	int visible;
	struct collection connections;
	uint16_t next_sport;
	unsigned char *pktbuf;
	uint32_t pktlen;

	/* mBoot: the state of the liveness connect probe below (mux_liveness_probe). */
	uint64_t liveness_at, liveness_probe_at;
	uint16_t liveness_port;
	uint16_t liveness_request;	/* a connect the sweep asked for, to be run outside its lock */
	void *preflight_cb_data;
	int version;
	uint16_t rx_seq;
	uint16_t tx_seq;
	/* The packet tap's view of the peer's numbering (mux_pkt_capture). */
	uint16_t peer_tx_seen;
	int peer_tx_seen_valid;
};

static struct collection device_list;
mutex_t device_list_mutex;

#define MBOOT_MUX_RING (256 * 1024)

static void mux_dump_open(struct mux_connection *conn)
{
	const char *dir = getenv("MBOOT_MUX_DUMP");
	if(!dir || !*dir)
		return;
	mkdir(dir, 0755); /* it is fine if it already exists */
	char path[PATH_MAX];
	snprintf(path, sizeof(path), "%s/conn-%d-%u-%u-fromdevice.bin", dir, conn->dev->id, conn->sport, conn->dport);
	conn->mux_dump_from = fopen(path, "wb");
	snprintf(path, sizeof(path), "%s/conn-%d-%u-%u-todevice-recent.bin", dir, conn->dev->id, conn->sport, conn->dport);
	conn->mux_dump_to = fopen(path, "wb");
	snprintf(path, sizeof(path), "%s/conn-%d-%u-%u-todevice.idx", dir, conn->dev->id, conn->sport, conn->dport);
	conn->mux_dump_index = fopen(path, "w");
	if(!conn->mux_ring)
		conn->mux_ring = malloc(MBOOT_MUX_RING);
	if(!conn->mux_ring) {
		usbmuxd_log(LL_WARNING, "mux tap: out of memory for the sliding window; only the device side will be kept");
	}
	usbmuxd_log(LL_INFO, "mux tap on connection %u->%u of device %d: %s/conn-%d-%u-%u-{fromdevice.bin,todevice-recent.bin,todevice.idx}",
			conn->sport, conn->dport, conn->dev->id, dir, conn->dev->id, conn->sport, conn->dport);
}

/* Rewrite the sliding window and say what it covers. The sequence of the first
 * byte in the file is what lets a reader line the bytes up against the [OUT]
 * packet log rather than guessing from an offset. */
static void mux_dump_flush(struct mux_connection *conn)
{
	if(!conn->mux_dump_to || !conn->mux_ring)
		return;
	fseek(conn->mux_dump_to, 0, SEEK_SET);
	fwrite(conn->mux_ring, 1, conn->mux_ring_len, conn->mux_dump_to);
	fflush(conn->mux_dump_to);
	if(conn->mux_dump_index) {
		fprintf(conn->mux_dump_index, "ring=%u first_seq=%u dropped=%u total_sent=%u tx_seq=%u\n",
				conn->mux_ring_len, conn->mux_ring_first_seq, conn->mux_ring_dropped,
				conn->mux_sent_total, conn->tx_seq);
		fflush(conn->mux_dump_index);
	}
	conn->mux_flushed_at = mstime64();
}

static void mux_dump_capture(struct mux_connection *conn, int to_device, uint32_t seq, const unsigned char *p, uint32_t len)
{
	if(!conn->mux_dump_from)
		return;
	if(!to_device) {
		fwrite(p, 1, len, conn->mux_dump_from);
		fflush(conn->mux_dump_from);
		return;
	}
	if(!conn->mux_ring || !len)
		return;
	if(conn->mux_ring_len + len > MBOOT_MUX_RING) {
		/* Slide: keep the second half and note that the first half is gone. */
		uint32_t keep = conn->mux_ring_len / 2;
		uint32_t drop = conn->mux_ring_len - keep;
		memmove(conn->mux_ring, conn->mux_ring + drop, keep);
		conn->mux_ring_len = keep;
		conn->mux_ring_first_seq += drop;
		conn->mux_ring_dropped += drop;
	}
	/* A gap here would mean this stack itself skipped sequence numbers, which is
	 * worth knowing: it would make the tap and the packet log disagree. */
	if(conn->mux_ring_len && seq != conn->mux_ring_next_seq)
		usbmuxd_log(LL_WARNING, "mux tap: connection %u->%u continues at seq %u but the window holds bytes up to %u",
				conn->sport, conn->dport, seq, conn->mux_ring_next_seq);
	if(!conn->mux_ring_len)
		conn->mux_ring_first_seq = seq;
	memcpy(conn->mux_ring + conn->mux_ring_len, p, len);
	conn->mux_ring_len += len;
	conn->mux_ring_next_seq = seq + len;
	conn->mux_sent_total += len;
	if(conn->mux_flushed_at == 0)
		conn->mux_flushed_at = mstime64();
}

/* ---- whole-packet tap, both directions (MBOOT_MUX_DUMP/mux-packets.log) ----
 *
 * There are two sequence spaces in this transport. struct mux_header carries a
 * 16-bit packet counter per side, and behind it (mux version 2) sits a TCP-like
 * block carrying 32-bit byte counters. Everything built to date speaks only the
 * second: a repair is a *new packet with a new packet number* carrying the
 * bytes the peer is missing (docs/RESTORE-ATTEMPT.md §runs 196-203).
 *
 * Runs 204-207 all end the same way and no byte-level repair touched them: the
 * guest stops acknowledging a hole exactly the size of its announced window,
 * 90-156 retransmissions draw no answer, and all four of its CPUs park inside
 * one kernel wait. What is left is the other space - a device-side mux that
 * insists its peer's packets arrive in order drops, silently and forever,
 * everything behind a packet it never got, and a byte-level repair cannot fill
 * that hole because it never re-sends the missing packet *as that packet*.
 *
 * The payload tap cannot answer this: mux_dump_capture() is handed the bytes
 * after the header has been parsed, and an acknowledgement packet has no
 * payload, so the guest's acknowledgements are not recorded anywhere at all.
 * This tap records the header of every packet in both directions, plus the TCP
 * block when there is one, and it computes the interesting number as it goes:
 * peer_tx_jump, how far the peer's packet counter leapt past the last one we
 * saw (zero means it numbers its packets contiguously, which is what a
 * strictly-in-order receiver would demand of us too).
 *
 * One write() per line: the bridge transcript shows what happens otherwise
 * (bridge/link.c carries the note), and a torn line here would destroy exactly
 * the counters this is for. */
static int mux_pkt_fd = -1;
static int mux_pkt_kind = 0;	/* set by the sender: 1 repair, 2 probe, 3 bare ack */

static void mux_pkt_open(void)
{
	const char *dir = getenv("MBOOT_MUX_DUMP");
	char path[PATH_MAX];

	if(!dir || !*dir)
		return;
	mkdir(dir, 0755);	/* it is fine if it already exists; device_add runs before
				   the per-connection tap, which used to be the only mkdir here */
	snprintf(path, sizeof(path), "%s/mux-packets.log", dir);
	mux_pkt_fd = open(path, O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0644);	/* one writer, one run */
	if(mux_pkt_fd < 0)
		usbmuxd_log(LL_ERROR, "mux packet tap: cannot open %s: %s", path, strerror(errno));
	else
		usbmuxd_log(LL_INFO, "mux packet tap: every mux packet, both directions, to %s", path);
}

static void mux_pkt_capture(struct mux_device *dev, int to_device, uint32_t proto,
				const struct mux_header *mhdr, const struct tcphdr *th,
				uint32_t total, uint32_t payload)
{
	char line[512];
	struct timeval tv;
	struct tm tm;
	int n, jump = 0;
	int v2 = (dev->version >= 2);
	uint16_t mux_tx = 0, mux_rx = 0;

	if(mux_pkt_fd < 0)
		return;
	if(v2) {
		mux_tx = ntohs(mhdr->tx_seq);
		mux_rx = ntohs(mhdr->rx_seq);
		if(!to_device) {
			if(dev->peer_tx_seen_valid && mux_tx != (uint16_t)(dev->peer_tx_seen + 1))
				jump = (int)(uint16_t)(mux_tx - dev->peer_tx_seen);
			dev->peer_tx_seen_valid = 1;
			dev->peer_tx_seen = mux_tx;
		}
	}
	gettimeofday(&tv, NULL);
	localtime_r(&tv.tv_sec, &tm);
	if(th) {
		n = snprintf(line, sizeof(line),
			"%02d:%02d:%02d.%03d mux %s dev=%d proto=%u muxver=%d total=%u payload=%u "
			"mux_tx=%u mux_rx=%u sport=%u dport=%u flags=0x%02x seq=%u ack=%u win=%u "
			"kind=%d peer_tx_jump=%d\n",
			tm.tm_hour, tm.tm_min, tm.tm_sec, (int)tv.tv_usec/1000,
			to_device ? "to  " : "from", dev->id, proto, dev->version, total, payload,
			mux_tx, mux_rx, ntohs(th->th_sport), ntohs(th->th_dport), th->th_flags,
			ntohl(th->th_seq), ntohl(th->th_ack), (uint32_t)ntohs(th->th_win) << 8,
			mux_pkt_kind, jump);
	} else {
		n = snprintf(line, sizeof(line),
			"%02d:%02d:%02d.%03d mux %s dev=%d proto=%u muxver=%d total=%u payload=%u "
			"mux_tx=%u mux_rx=%u kind=%d peer_tx_jump=%d\n",
			tm.tm_hour, tm.tm_min, tm.tm_sec, (int)tv.tv_usec/1000,
			to_device ? "to  " : "from", dev->id, proto, dev->version, total, payload,
			mux_tx, mux_rx, mux_pkt_kind, jump);
	}
	mux_pkt_kind = 0;
	if(n <= 0)
		return;
	if(n > (int)sizeof(line))
		n = sizeof(line);
	{
		int off = 0;
		while(off < n) {
			ssize_t w = write(mux_pkt_fd, line + off, n - off);
			if(w > 0) {
				off += (int)w;
			} else if(w < 0 && errno == EINTR) {
				continue;
			} else {
				break;
			}
		}
	}
}

/* Forward: the three senders, so a stall can be answered from earlier in the
 * file (device_ask_for_window sits with the rest of the stall machinery). */
static int send_tcp_at(struct mux_connection *conn, uint8_t flags, uint32_t seq, const unsigned char *data, int length);
static int send_tcp_ack(struct mux_connection *conn);
static void update_connection(struct mux_connection *conn);

/* How much of a connection's unacknowledged output to hold for retransmission.
 * Two megabytes against a peer window of at most 131072: the ring is never the
 * limit in practice, and if it ever is, the log says so rather than losing the
 * fact. MBOOT_MUX_RTX_BYTES=0 turns the whole thing off. */
static uint32_t mux_rtx_size(void)
{
	const char *s = getenv("MBOOT_MUX_RTX_BYTES");
	if(s && *s) return (uint32_t)strtoul(s, NULL, 10);
	return 2u << 20;
}

/* Resend from the first unacknowledged byte whatever the peer's numbering says? The
 * rtx_holes note says why that is not the default: on this peer it has produced one
 * reset (run 210) and four silences (197/201/203/208). The knob is here to keep the
 * old behaviour one environment variable away for anyone who wants to watch it fail. */
/* Judge the device's window against what it has taken rather than against what it has
 * acknowledged? The note in update_connection() carries the runs this was decided from;
 * =0 puts the acknowledged-bytes accounting back. */
/* Whether to spend the device's announced window as a budget that is re-opened only
 * when the device changes it, rather than against the bytes we have put on the wire and
 * not yet been acknowledged. Run 213 is why the answer is no by default. */
static int mux_spend_announcement(void)
{
	const char *s = getenv("MBOOT_MUX_SPEND_ANNOUNCEMENT");
	if(s && *s) return strcmp(s, "0") != 0;
	return 0;
}

static int mux_rtx_force(void)
{
	const char *s = getenv("MBOOT_MUX_RTX_FORCE");
	if(s && *s) return strcmp(s, "0") != 0;
	return 0;
}

/* Remember what was just put on the wire for this connection. */
static void rtx_record(struct mux_connection *conn, uint32_t seq, const unsigned char *data, uint32_t length)
{
	if(conn->rtx_size == 0 || length == 0)
		return;
	if(!conn->rtx_buf) {
		conn->rtx_buf = malloc(conn->rtx_size);
		if(!conn->rtx_buf) {
			usbmuxd_log(LL_WARNING, "mux rtx: could not allocate %u bytes to hold unacknowledged "
				"output; connection %u->%u cannot retransmit", conn->rtx_size, conn->sport, conn->dport);
			conn->rtx_size = 0;
			return;
		}
	}
	if(!conn->rtx_ready) {
		conn->rtx_ready = 1;
		conn->rtx_first = seq;
		conn->rtx_last = seq;
	}

	/* A jump forward in the sequence numbers means the bytes in between were never
	 * sent, so nothing before the jump can be retransmitted in order: a repair has
	 * to start at the first number the peer is missing, and that is now this one.
	 * Sending never jumps in practice - every send_tcp_at for a connection carries
	 * seq == tx_seq - but if a repair and a new segment ever raced, closing the held
	 * window here is what keeps rtx_slice from offering bytes that are not what they
	 * claim to be. */
	if(conn->rtx_ready && seq > conn->rtx_last) {
		/* The only way a hole can exist on this link: a send that skipped sequence
		 * numbers, so the bytes in between were never put on the wire. Counting it
		 * is what lets a stall be told apart from a hole (see rtx_holes). */
		conn->rtx_holes += seq - conn->rtx_last;
		conn->rtx_first = seq;
		conn->rtx_last = seq;
	}
	if(seq + length <= conn->rtx_first)
		return;	/* wholly older than anything still held */

	/* The ring is addressed by sequence number modulo its size, so a span longer
	 * than the ring can only keep its newest rtx_size bytes; the rest have nowhere
	 * to live and are counted as forgotten below. Storing the whole span would walk
	 * off the end of the buffer. */
	uint32_t from = seq, count = length;
	if(length > conn->rtx_size) {
		from = seq + length - conn->rtx_size;
		count = conn->rtx_size;
	}
	uint32_t off = from % conn->rtx_size;
	uint32_t tail = conn->rtx_size - off;
	const unsigned char *src = data + (from - seq);
	if(count <= tail)
		memcpy(conn->rtx_buf + off, src, count);
	else {
		memcpy(conn->rtx_buf + off, src, tail);
		memcpy(conn->rtx_buf, src + tail, count - tail);
	}
	if(seq + length > conn->rtx_last)
		conn->rtx_last = seq + length;
	if(conn->rtx_last - conn->rtx_first > conn->rtx_size) {
		/* Overwrote the oldest unacknowledged bytes: the peer's window is bigger
		 * than the memory set aside to repair it, and those bytes can no longer be
		 * given back. Say so, because it shows up later as a stall that cannot be
		 * repaired and would otherwise look mysterious. */
		uint32_t drop = conn->rtx_last - conn->rtx_first - conn->rtx_size;
		conn->rtx_first += drop;
		conn->rtx_dropped += drop;
		usbmuxd_log(LL_WARNING, "mux rtx: connection %u->%u forgot %u of the oldest unacknowledged "
			"bytes (ring=%u unacked=%u): they cannot be retransmitted",
			conn->sport, conn->dport, drop, conn->rtx_size, conn->tx_seq - conn->rx_ack);
	}
	if(conn->rtx_first < conn->rx_ack)
		conn->rtx_first = conn->rx_ack;
}

/* A contiguous run of retained bytes starting at seq, or NULL if we do not have
 * them. The run stops at a ring wrap so the caller can send it in one piece. */
static const unsigned char *rtx_slice(struct mux_connection *conn, uint32_t seq, uint32_t *len)
{
	if(!conn->rtx_ready || conn->rtx_size == 0 || seq < conn->rtx_first || seq >= conn->rtx_last) {
		*len = 0;
		return NULL;
	}
	uint32_t off = seq % conn->rtx_size;
	uint32_t run = conn->rtx_size - off;	/* contiguous up to the wrap */
	uint32_t have = conn->rtx_last - seq;
	*len = (run < have) ? run : have;
	return conn->rtx_buf + off;
}

static void connection_teardown(struct mux_connection *conn);

/* One line for a connection that has stopped moving, so the reason is in the log
 * rather than reconstructed from 35000 packet lines afterwards. */
static void mux_report_stall(struct mux_connection *conn, uint64_t now)
{
	uint32_t outstanding = conn->tx_seq - conn->rx_ack;
	/* Progress since the last look ends the story: a stream in flight has
	 * unacked bytes all the time, and reporting that would be noise. Only a
	 * connection whose two counters have both sat still is stuck. */
	int moved = (conn->tx_seq != conn->mux_seen_tx_seq) ||
	            (conn->rx_ack != conn->mux_seen_rx_ack);
	conn->mux_seen_tx_seq = conn->tx_seq;
	conn->mux_seen_rx_ack = conn->rx_ack;
	if(moved) {
		conn->mux_stalled_since = 0;
		return;
	}
	if(conn->sendable > 0 && outstanding == 0)
		return;
	if(!conn->mux_stalled_since)
		conn->mux_stalled_since = now;
	if(now - conn->mux_stalled_since < 5000)
		return;
	if(conn->mux_stalled_logged_at && now - conn->mux_stalled_logged_at < 10000)
		return;
	conn->mux_stalled_logged_at = now;
	usbmuxd_log(LL_INFO, "mux stall: connection %u->%u of device %d has not moved for %us: sendable=%u "
			"outstanding_unacked=%u peer_window=%u tx_seq=%u rx_ack=%u client_wants_to_send=%d "
			"(this stack never retransmits: a segment the device did not take is a hole nothing closes)",
			conn->sport, conn->dport, conn->dev->id, (unsigned)(now - conn->mux_stalled_since) / 1000,
			conn->sendable, outstanding,
			conn->rx_win, conn->tx_seq, conn->rx_ack,
			client_pending_input(conn->client));
}

/* How often to ask a device that stopped taking bytes: every 5 s by default.
 *
 * Run 201 settled which of the two asks actually does something. The ASR payload
 * connection froze with peer_window=33024 and outstanding_unacked=33024 - the
 * device's announced window covering exactly what was owed - and 273 bare ACKs
 * over 22 minutes drew no reply whatsoever: not one packet on any connection of
 * the device, on the endpoint where its ACKs arrive. A bare ACK asks nothing of
 * the peer, because TCP does not acknowledge an acknowledgement, so asking that
 * way is indistinguishable from not asking. What does make a quiet peer answer
 * is a byte of real payload at the sequence number it is waiting for, which is
 * the persist probe real TCP uses for exactly this state. So the probe is the
 * default here and MBOOT_MUX_PROBE_BYTES=0 turns it off. */
static uint64_t mux_keepalive_ms(void)
{
	const char *s = getenv("MBOOT_MUX_KEEPALIVE_MS");
	if(s && *s) return (uint64_t)strtoull(s, NULL, 10);
	return 5000;
}

/**
 * How often a hole gets another go.
 *
 * The keepalive clock is a politeness clock: five seconds between asks is right
 * when the question is "is your window still shut?". It is the wrong clock for a
 * hole. Run 203 showed what the keepalive clock does to a payload: the device
 * dup-ACKed a missing segment eighty-one times in three minutes, each repair went
 * out on the five-second clock and then doubled, and the stream ran at 1.4 MB/s
 * where the link had already shown it can do nineteen. 260 MB of a 2 GB image is
 * as far as that got before the guest's asr gave up on the transfer. A hole wants
 * a retransmission clock measured in milliseconds; the backoff still grows from
 * it, but it starts at a quarter of a second and stops at four.
 */
static uint64_t mux_rtx_ms(void)
{
	const char *s = getenv("MBOOT_MUX_RTX_MS");
	if(s && *s) return (uint64_t)strtoull(s, NULL, 10);
	uint64_t ms = mux_keepalive_ms() / 4;
	return ms ? ms : 1;
}

/* Whether to ask a silent device for its window with a byte rather than with an
 * acknowledgement (see device_ask_for_window). Default off: the runs that looked like
 * they needed asking (197, 199, 201, 208) turned out to be stopped by our own window
 * arithmetic, which update_connection() now reads the way the device announces it, and
 * run 210 showed a byte the device already has is answered with a connection reset.
 * MBOOT_MUX_PROBE_BYTES=1 puts the asking back. */
/* Ask a silent peer for a window with one byte at tx_seq, outside the window it
 * announced. Run 215 is the state this exists for: the payload connection had 114688
 * bytes unacknowledged against an announced window of 114688 - room zero by any honest
 * arithmetic - after a window that had been moving (98304, 81920, 65536) as the device
 * consumed, and then mutual silence: we had nothing the window allowed, the device had
 * nothing new to report until we sent something. A bare ACK asks for nothing and was
 * answered with nothing eight seconds apart, forever. The byte at tx_seq is the next
 * number a device that took everything is waiting for, which is why this is safe here
 * where run 210's resend of 114688 bytes at rx_ack was not: that one started a hundred
 * thousand bytes below what the device expected, and its reset said so. */
static int mux_probe_bytes_enabled(void)
{
	const char *s = getenv("MBOOT_MUX_PROBE_BYTES");
	if(s && *s) return strcmp(s, "0") != 0;
	return 1;
}

/* Should the ask path require progress before it calls a connection shut? On by
 * default; MBOOT_MUX_SHUT_GATE=0 restores the window-only test. */
static int mux_shut_gate_enabled(void)
{
	const char *s = getenv("MBOOT_MUX_SHUT_GATE");
	if(s && *s) return strcmp(s, "0") != 0;
	return 1;
}

/**
 * Ask a device that has shut its window and is saying nothing.
 *
 * Called on a clock from device_check_timeouts(), the only place in this loop
 * that runs for a connection whose peer went quiet. The condition for acting is
 * precise: the device owes us bytes (outstanding > 0, so it is not an idle
 * connection) and its announced window covers none of them (sendable == 0).
 */
static void device_ask_for_window(struct mux_connection *conn, uint64_t now)
{
	uint32_t outstanding = conn->tx_seq - conn->rx_ack;

	if(conn->state != CONN_CONNECTED || outstanding == 0 || conn->sendable > 0) {
		conn->mux_shut_since = 0;
		conn->mux_ask_gated = 0;
		conn->mux_ask_seen_rx_ack = conn->rx_ack;
		conn->mux_ask_seen_tx_seq = conn->tx_seq;
		return;
	}

	/* Is it stalled, or is it a stream? A transfer in flight has unacked bytes the
	 * whole time, so the test above is true at 9.5 MB/s; only the peer failing to
	 * credit anything means anything. If it credited bytes since the last look, this
	 * is not a shut window and nothing should be sent on it - least of all a byte
	 * outside the room the peer announced. */
	if(mux_shut_gate_enabled() && conn->rx_ack != conn->mux_ask_seen_rx_ack) {
		uint32_t credited = conn->rx_ack - conn->mux_ask_seen_rx_ack;
		if(!conn->mux_ask_gated) {
			conn->mux_ask_gated = 1;
			usbmuxd_log(LL_INFO, "mux window: connection %u->%u of device %d fails the window "
				"test (peer_window=%u outstanding_unacked=%u sendable=0) but the device credited "
				"%u bytes since the last look: not stalled, not asking "
				"(MBOOT_MUX_SHUT_GATE=0 asks anyway)",
				conn->sport, conn->dport, conn->dev->id, conn->rx_win, outstanding, credited);
		}
		conn->mux_shut_since = 0;
		conn->mux_ask_seen_rx_ack = conn->rx_ack;
		conn->mux_ask_seen_tx_seq = conn->tx_seq;
		return;
	}
	conn->mux_ask_gated = 0;
	conn->mux_ask_seen_rx_ack = conn->rx_ack;
	conn->mux_ask_seen_tx_seq = conn->tx_seq;
	if(!conn->mux_shut_since) {
		conn->mux_shut_since = now;
		return;
	}

	uint64_t ms = mux_keepalive_ms();
	if(ms == 0 || now - conn->mux_shut_since < ms)
		return;
	unsigned shut_for = (unsigned)(now - conn->mux_shut_since) / 1000;
	conn->mux_shut_since = now;
	conn->mux_keepalives++;

	/* Has the client actually got something for the device? If not, this is a
	 * connection we are done with and there is no flow to reopen. */
	int pending = client_pending_input(conn->client);

	usbmuxd_log(LL_INFO, "mux window: connection %u->%u of device %d has been shut for %us "
			"(peer_window=%u outstanding_unacked=%u sendable=%u client_wants_to_send=%d); "
			"asking for a window update with a bare ACK (ask #%d)",
			conn->sport, conn->dport, conn->dev->id, shut_for,
			conn->rx_win, outstanding, conn->sendable, pending,
			conn->mux_keepalives);

	if(send_tcp_ack(conn) < 0)
		return;

	/* The byte probe, if the bare ACKs have not helped and it was turned on. One
	 * byte outstanding at a time: until the device ACKs past it the same byte is
	 * resent at the same sequence number rather than consuming more of the stream,
	 * so a probe the device dropped costs nothing but a delay.
	 *
	 * Skipped only when a repair can actually hand the device something it is
	 * missing: that resends real bytes at the number it is waiting for and does
	 * everything a probe was trying to do. When the repair has nothing legitimate
	 * to resend - which is every case the rtx_holes note describes - this one byte
	 * at tx_seq is the only ask left that this peer can answer. Runs 197/201/208
	 * are what happens without it: a shut window, a bare ACK the peer has no reason
	 * to credit, and silence forever after (273 bare ACKs in run 201, zero replies).
	 * This gate is why no run so far has logged a single probe byte. */
	if(!mux_probe_bytes_enabled() || pending <= 0 ||
			(conn->rtx_ready && conn->rtx_holes > 0))
		return;
	if(conn->mux_keepalives < 3 && !conn->mux_probe_pending)
		return;

	unsigned char *p;
	int res;
	mux_pkt_kind = 2;	/* the packet tap marks this one as a persist probe */
	if(conn->mux_probe_pending) {
		p = &conn->mux_probe_byte;
		res = send_tcp_at(conn, TH_ACK, conn->mux_probe_seq, p, 1);
		/* The ask count is what MBOOT_MUX_BREAK_WINDOW paces itself on, and the byte
		 * of run 223's evidence is that this counter only moved on the *first* probe:
		 * 272 probe bytes went, the counter stayed at 1, and no overshoot was ever
		 * granted. Every unanswered ask counts, not every distinct probe. */
		conn->mux_probes++;
		usbmuxd_log(LL_INFO, "mux probe: resending the byte at seq=%u of connection %u->%u (%u)",
				conn->mux_probe_seq, conn->sport, conn->dport, *p);
	} else {
		int n = client_read(conn->client, conn->ob_buf, 1);
		if(n <= 0) {
			if(n < 0)
				connection_teardown(conn);
			return;
		}
		conn->mux_probe_seq = conn->tx_seq;
		conn->mux_probe_byte = conn->ob_buf[0];
		conn->mux_probe_pending = 1;
		conn->tx_seq += 1;
		p = &conn->mux_probe_byte;
		res = send_tcp_at(conn, TH_ACK, conn->mux_probe_seq, p, 1);
		conn->mux_probes++;
		usbmuxd_log(LL_INFO, "mux probe: one byte at seq=%u of connection %u->%u (%u), sent past "
			"the device's announced window (%u)",
			conn->mux_probe_seq, conn->sport, conn->dport, *p, conn->rx_win);
	}
	if(res < 0) {
		usbmuxd_log(LL_ERROR, "mux probe: could not send on connection %u->%u",
			conn->sport, conn->dport);
		connection_teardown(conn);
		return;
	}
	mux_dump_capture(conn, 1, conn->mux_probe_seq, p, 1);
	update_connection(conn);
}

/**
 * Hand a quiet device back the bytes it is missing.
 *
 * Run 201 settled what an ask of the other kind is worth: 273 bare ACKs over 22
 * minutes on the ASR payload connection, and the device sent nothing at all in
 * that time - not on that connection, not on any other, not once. TCP does not
 * acknowledge an acknowledgement, so a segment with no bytes in it asks nothing
 * the peer is obliged to answer. What a sender is supposed to do when its peer
 * goes quiet with bytes outstanding is send again, from the first byte the peer
 * has not acknowledged, inside the window the peer itself announced: a peer that
 * has those bytes moves its ACK, a peer that is missing them gets them, and both
 * answers are useful. That is what this does, on a backoff like a retransmission
 * timer (the first attempt one keepalive interval after the connection stopped
 * moving, then doubling up to 30 s) so a long stall costs traffic gradually
 * rather than a burst every five seconds.
 *
 * The byte probe is the special case where there is nothing outstanding to
 * resend but the peer announced a zero window: with nothing in flight, the only
 * way to learn the window again is to offer a byte it can accept.
 *
 * Run 210 corrected the premise above. "Send again from the first byte the peer
 * has not acknowledged" assumes an unacknowledged byte is an unreceived byte, and
 * on this link that is false: the guest reads from its TCP buffer into its
 * application as fast as it can write to disk, and its ACK arrives afterwards, so
 * a window's worth of "unacked" bytes is usually a window's worth of bytes it
 * already has. Retransmit them and the answer is a reset naming the number it
 * expected, which was our own tx_seq. Runs 197/201/203/208 are the same act with a
 * different ending: the peer ignored the replays and said nothing more, ever. So
 * the resend now has to clear the two tests in the body below - the peer's own
 * window has to admit it could be missing a byte, and this connection has to have
 * left a gap in its own sequence numbers at some point - and when it does not,
 * what goes out instead is a persist probe: one byte at tx_seq, the number a peer
 * that took everything is expecting.
 */
static void device_repair_stream(struct mux_connection *conn, uint64_t now)
{
	uint32_t unacked = conn->tx_seq - conn->rx_ack;

	if(conn->state != CONN_CONNECTED) {
		conn->mux_repair_at = 0;
		return;
	}
	/* With window to spare there is no *need* to resend, but a repair that a duplicate
	 * acknowledgement armed is information, not a need: the peer is saying "I am still
	 * waiting at this number" and real TCP answers that with fast retransmit rather
	 * than by filling the window and hoping. So: skip only when nothing is armed. */
	if(conn->sendable > 0 && !conn->mux_repair_at) {
		conn->mux_repair_at = 0;
		return;
	}
	if(unacked == 0 && client_pending_input(conn->client) <= 0) {
		/* Nothing owed and nothing waiting: an idle connection, not a stalled one. */
		conn->mux_repair_at = 0;
		return;
	}

	uint64_t ms = mux_rtx_ms();
	if(ms == 0)
		return;
	if(!conn->mux_repair_at) {
		conn->mux_repair_at = now + ms;
		conn->mux_repair_ack = conn->rx_ack;
		return;
	}
	if(now < conn->mux_repair_at)
		return;
	/* Run 257: the shape that armed this timer - window shut, a second gone by,
	 * bytes outstanding - is also the shape of a pipe working perfectly. The
	 * wire in run 257 says so: twelve ACKs in thirty-six milliseconds, each a
	 * ninety-kilobyte stride (3371608679, 3371702151, ... 3372415115 at
	 * 06:45:57.896), the mark of a consumer merely slower than the pump. The
	 * resend that went out at 06:45:59.300 handed the device 114688 bytes it
	 * was already chewing through; the device marched its ACK straight through
	 * them as new stream, its window fell to zero, and ASR died at 120520 of
	 * 131092 bytes with `failed to invert APFS image`. A full window is not a
	 * hole: it is only a hole if the ACK has stopped moving, so the timer may
	 * now fire on the number it was armed at and nowhere else.
	 * MBOOT_MUX_RTX_FORCE does not bypass this: force still means "the peer is
	 * stuck and I know where", never "replay a healthy stream at random". A
	 * one-byte move is excluded because that is what a taken persist probe
	 * costs, and a device that only ever answers probes is as stuck as it
	 * looks. */
	if((int32_t)(conn->rx_ack - conn->mux_repair_ack) > 1) {
		if(now - conn->mux_progress_logged_at >= 10000) {
			conn->mux_progress_logged_at = now;
			usbmuxd_log(LL_INFO, "mux repair: connection %u->%u of device %d has %u bytes "
				"outstanding and its window is shut, but the device's ACK moved %u bytes "
				"while the repair timer ran (%u -> %u): nothing is missing, the consumer is "
				"just slower than the pump, so nothing is being resent.",
				conn->sport, conn->dport, conn->dev->id, conn->tx_seq - conn->rx_ack,
				conn->rx_ack - conn->mux_repair_ack, conn->mux_repair_ack, conn->rx_ack);
			}
		conn->mux_repair_at = now + ms;
		conn->mux_repair_ack = conn->rx_ack;
		conn->mux_repairs = 0;
		return;
	}

	conn->mux_repairs++;
	conn->mux_repaired_at = now;
	uint64_t next = ms << (conn->mux_repairs < 5 ? conn->mux_repairs - 1 : 4);
	if(next > 4000) next = 4000;
	conn->mux_repair_at = now + next;

	if(unacked == 0) {
		/* Zero window with nothing in flight: only a byte of payload makes the peer
		 * state its window again. */
		device_ask_for_window(conn, now);
		return;
	}

	/* Where a resend can actually start: the peer's ACK says everything below it is
	 * accounted for, and the buffer says what of the rest we still hold. When the ring
	 * has already forgotten the oldest bytes (rtx_dropped) starting at rx_ack only asks
	 * for bytes that cannot be produced, so start at the oldest byte still held. */
	uint32_t from = conn->rx_ack;
	if(conn->rtx_ready && conn->rtx_first > from)
		from = conn->rtx_first;
	uint32_t owed = (conn->tx_seq - from < conn->rx_win) ? conn->tx_seq - from : conn->rx_win;
	uint32_t resent = 0;
	int res = 0;

	/* Run 210: the device had every byte this connection had ever sent, was slow to
	 * say so, and took our replayed window as a protocol violation - reset, connection
	 * gone, 393 MB of ASR payload short, and its mux saying why in the reset itself
	 * ("th.th_seq = 1756207021, expected 1756321709", the second number being our own
	 * tx_seq). A resend therefore needs a hole it is closing, and the only holes this
	 * stack can point at are the ones it leaves itself: sequence numbers skipped on the
	 * way out, counted in rtx_holes. Where there is none, what goes out instead is the
	 * persist probe inside device_ask_for_window(): one byte at tx_seq, which is the
	 * number a peer that took everything is waiting for and equally the number a peer
	 * missing a byte wants, so it asks the question either way without ever handing
	 * over a byte twice. */
	if(!mux_rtx_force() && conn->rtx_holes == 0) {
		conn->mux_refused++;
		if(now - conn->mux_refused_logged_at >= 5000) {
			conn->mux_refused_logged_at = now;
			usbmuxd_log(LL_INFO, "mux repair: connection %u->%u of device %d will not resend the "
				"%u bytes at seq=%u: this connection has never skipped a sequence number, so there "
				"is no hole here for a resend to close, and this device answers a byte it already "
				"has by resetting the connection (the rtx_holes note has the run 210 reset). "
				"unacked=%u tx_seq=%u window_now=%u largest_window_seen=%u "
				"acknowledged_while_held=%u skipped_numbers=%u resends_skipped=#%u. Asking for its "
				"window instead; MBOOT_MUX_RTX_FORCE=1 puts the unconditional resend back.",
				conn->sport, conn->dport, conn->dev->id, owed, conn->rx_ack,
				unacked, conn->tx_seq, conn->rx_win, conn->rx_win_max,
				conn->rtx_consumed, conn->rtx_holes, conn->mux_refused);
		}
		device_ask_for_window(conn, now);
		return;
	}

	while(resent < owed && res >= 0) {
		uint32_t len = 0;
		const unsigned char *p = rtx_slice(conn, from + resent, &len);
		if(!p) {
			usbmuxd_log(LL_WARNING, "mux repair: connection %u->%u cannot retransmit: the bytes at "
				"seq=%u are not held any more (held %u..%u, unacked=%u, forgotten=%u). "
				"MBOOT_MUX_RTX_BYTES is smaller than this peer's window.",
				conn->sport, conn->dport, from + resent, conn->rtx_first, conn->rtx_last,
				unacked, conn->rtx_dropped);
			break;
		}
		uint32_t take = len;
		if(take > owed - resent) take = owed - resent;
		if(take > conn->max_payload) take = conn->max_payload;
		mux_pkt_kind = 1;	/* retransmitted bytes: the tap marks every one of them */
		res = send_tcp_at(conn, TH_ACK, from + resent, p, take);
		if(res >= 0)
			resent += take;
	}
	if(res < 0) {
		usbmuxd_log(LL_ERROR, "mux repair: could not retransmit on connection %u->%u of device %d",
			conn->sport, conn->dport, conn->dev->id);
		connection_teardown(conn);
		return;
	}
	usbmuxd_log(LL_INFO, "mux repair: connection %u->%u of device %d has sent %u bytes the device "
		"has not acknowledged; resent %u of them at seq=%u (peer_window=%u tx_seq=%u resend_from=%u "
		"repair #%u, next attempt in %us). A device that already has them moves its ACK; one that "
		"does not has been missing them, and this is how the hole closes.",
		conn->sport, conn->dport, conn->dev->id, unacked, resent, from,
		conn->rx_win, conn->tx_seq, conn->rx_ack, conn->mux_repairs, (unsigned)(next / 1000));
	conn->mux_repair_ack = conn->rx_ack;
}


static struct mux_device* get_mux_device_for_id(int device_id)
{
	struct mux_device *dev = NULL;
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *cdev, &device_list) {
		if(cdev->id == device_id) {
			dev = cdev;
			break;
		}
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);

	return dev;
}

static struct mux_connection* get_mux_connection(int device_id, struct mux_client *client)
{
	struct mux_connection *conn = NULL;
	FOREACH(struct mux_device *dev, &device_list) {
		if(dev->id == device_id) {
			FOREACH(struct mux_connection *lconn, &dev->connections) {
				if(lconn->client == client) {
					conn = lconn;
					break;
				}
			} ENDFOREACH
			break;
		}
	} ENDFOREACH

	return conn;
}

static int get_next_device_id(void)
{
	while(1) {
		int ok = 1;
		mutex_lock(&device_list_mutex);
		FOREACH(struct mux_device *dev, &device_list) {
			if(dev->id == next_device_id) {
				next_device_id++;
				ok = 0;
				break;
			}
		} ENDFOREACH
		mutex_unlock(&device_list_mutex);
		if(ok)
			return next_device_id++;
	}
}

static int send_packet(struct mux_device *dev, enum mux_protocol proto, void *header, const void *data, int length)
{
	unsigned char *buffer;
	int hdrlen;
	int res;

	switch(proto) {
		case MUX_PROTO_VERSION:
			hdrlen = sizeof(struct version_header);
			break;
		case MUX_PROTO_SETUP:
			hdrlen = 0;
			break;
		case MUX_PROTO_TCP:
			hdrlen = sizeof(struct tcphdr);
			break;
		default:
			usbmuxd_log(LL_ERROR, "Invalid protocol %d for outgoing packet (dev %d hdr %p data %p len %d)", proto, dev->id, header, data, length);
			return -1;
	}
	usbmuxd_log(LL_SPEW, "send_packet(%d, 0x%x, %p, %p, %d)", dev->id, proto, header, data, length);

	int mux_header_size = ((dev->version < 2) ? 8 : sizeof(struct mux_header));

	int total = mux_header_size + hdrlen + length;

	if(total > USB_MTU) {
		usbmuxd_log(LL_ERROR, "Tried to send packet larger than USB MTU (hdr %d data %d total %d) to device %d", hdrlen, length, total, dev->id);
		return -1;
	}

	buffer = malloc(total);
	struct mux_header *mhdr = (struct mux_header *)buffer;
	mhdr->protocol = htonl(proto);
	mhdr->length = htonl(total);
	if (dev->version >= 2) {
		mhdr->magic = htonl(0xfeedface);
		if (proto == MUX_PROTO_SETUP) {
			dev->tx_seq = 0;
			dev->rx_seq = 0xFFFF;
		}
		mhdr->tx_seq = htons(dev->tx_seq);
		mhdr->rx_seq = htons(dev->rx_seq);
		dev->tx_seq++;
	}
	memcpy(buffer + mux_header_size, header, hdrlen);
	if(data && length)
		memcpy(buffer + mux_header_size + hdrlen, data, length);

	/* Record the packet as it goes out, header and all: the packet counters in
	 * it are the subject of the whole question (see mux_pkt_capture). */
	mux_pkt_capture(dev, 1, proto, mhdr,
			(proto == MUX_PROTO_TCP) ? (struct tcphdr *)(buffer + mux_header_size) : NULL,
			total, length);

	if((res = usb_send(dev->usbdev, buffer, total)) < 0) {
		usbmuxd_log(LL_ERROR, "usb_send failed while sending packet (len %d) to device %d: %d", total, dev->id, res);
		free(buffer);
		return res;
	}
	return total;
}

static uint16_t find_sport(struct mux_device *dev)
{
	if(collection_count(&dev->connections) >= 65535)
		return 0; //insanity

	while(1) {
		int ok = 1;
		FOREACH(struct mux_connection *conn, &dev->connections) {
			if(dev->next_sport == conn->sport) {
				dev->next_sport++;
				ok = 0;
				break;
			}
		} ENDFOREACH
		if(ok)
			return dev->next_sport++;
	}
}

static int send_anon_rst(struct mux_device *dev, uint16_t sport, uint16_t dport, uint32_t ack)
{
	struct tcphdr th;
	memset(&th, 0, sizeof(th));
	th.th_sport = htons(sport);
	th.th_dport = htons(dport);
	th.th_ack = htonl(ack);
	th.th_flags = TH_RST;
	th.th_off = sizeof(th) / 4;

	usbmuxd_log(LL_DEBUG, "[OUT] dev=%d sport=%d dport=%d flags=0x%x", dev->id, sport, dport, th.th_flags);

	int res = send_packet(dev, MUX_PROTO_TCP, &th, NULL, 0);
	return res;
}

static int send_tcp_at(struct mux_connection *conn, uint8_t flags, uint32_t seq, const unsigned char *data, int length)
{
	struct tcphdr th;
	memset(&th, 0, sizeof(th));
	th.th_sport = htons(conn->sport);
	th.th_dport = htons(conn->dport);
	th.th_seq = htonl(seq);
	th.th_ack = htonl(conn->tx_ack);
	th.th_flags = flags;
	th.th_off = sizeof(th) / 4;
	th.th_win = htons(conn->tx_win >> 8);

	usbmuxd_log(LL_DEBUG, "[OUT] dev=%d sport=%d dport=%d seq=%d ack=%d flags=0x%x window=%d[%d] len=%d",
		conn->dev->id, conn->sport, conn->dport, seq, conn->tx_ack, flags, conn->tx_win, conn->tx_win >> 8, length);

	int res = send_packet(conn->dev, MUX_PROTO_TCP, &th, data, length);
	if(res >= 0) {
		conn->tx_acked = conn->tx_ack;
		conn->last_ack_time = mstime64();
		conn->flags &= ~CONN_ACK_PENDING;
		/* Hold what went out so it can be given back if the device never took it. */
		rtx_record(conn, seq, (const unsigned char *) data, length);
		/* Charge the device's latest window announcement for what this spent from it.
		 * A retransmission is not charged: it was charged the first time, and the peer
		 * is behind tx_seq for those bytes by definition. */
		if(length > 0 && seq >= conn->tx_seq)
			conn->tx_spent += length;
	}
	return res;
}

static int send_tcp(struct mux_connection *conn, uint8_t flags, const unsigned char *data, int length)
{
	return send_tcp_at(conn, flags, conn->tx_seq, data, length);
}

static void connection_teardown(struct mux_connection *conn)
{
	int res;
	int size;
	if(conn->state == CONN_DEAD)
		return;
	usbmuxd_log(LL_DEBUG, "connection_teardown dev %d sport %d dport %d", conn->dev->id, conn->sport, conn->dport);
	if(conn->dev->state != MUXDEV_DEAD && conn->state != CONN_DYING && conn->state != CONN_REFUSED) {
		res = send_tcp(conn, TH_RST, NULL, 0);
		if(res < 0)
			usbmuxd_log(LL_ERROR, "Error sending TCP RST to device %d (%d->%d)", conn->dev->id, conn->sport, conn->dport);
	}
	if(conn->client) {
		if(conn->state == CONN_REFUSED || conn->state == CONN_CONNECTING) {
			client_notify_connect(conn->client, RESULT_CONNREFUSED);
		} else {
			conn->state = CONN_DEAD;
			if((conn->events & POLLOUT) && conn->ib_size > 0){
				usbmuxd_log(LL_DEBUG, "%s: flushing buffer to client (%u bytes)", __func__, conn->ib_size);
				uint64_t tm_last = mstime64();
				while(1){
					size = client_write(conn->client, conn->ib_buf, conn->ib_size);
					if(size < 0) {
						usbmuxd_log(LL_ERROR, "%s: aborting buffer flush to client after error.", __func__);
						break;
					} else if (size == 0) {
						uint64_t tm_now = mstime64();
						if (tm_now - tm_last > 1000) {
							usbmuxd_log(LL_ERROR, "%s: aborting buffer flush to client after unsuccessfully attempting for %dms.", __func__, (int)(tm_now - tm_last));
							break;
						}
						usleep(10000);
						continue;
					}
					if(size == (int)conn->ib_size) {
						conn->ib_size = 0;
						break;
					} else {
						conn->ib_size -= size;
						memmove(conn->ib_buf, conn->ib_buf + size, conn->ib_size);
					}
					tm_last = mstime64();
				}
			}
			client_close(conn->client);
		}
	}
	free(conn->ib_buf);
	free(conn->ob_buf);
	free(conn->rtx_buf);
	mux_dump_flush(conn);
	if(conn->mux_dump_from) {
		fclose(conn->mux_dump_from);
		fclose(conn->mux_dump_to);
		if(conn->mux_dump_index)
			fclose(conn->mux_dump_index);
		conn->mux_dump_from = conn->mux_dump_to = conn->mux_dump_index = NULL;
	}
	free(conn->mux_ring);
	collection_remove(&conn->dev->connections, conn);
	free(conn);
}

int device_start_connect(int device_id, uint16_t dport, struct mux_client *client)
{
	struct mux_device *dev = get_mux_device_for_id(device_id);
	if(!dev) {
		usbmuxd_log(LL_WARNING, "Attempted to connect to nonexistent device %d", device_id);
		return -RESULT_BADDEV;
	}

	uint16_t sport = find_sport(dev);
	if(!sport) {
		usbmuxd_log(LL_WARNING, "Unable to allocate port for device %d", device_id);
		return -RESULT_BADDEV;
	}

	struct mux_connection *conn;
	conn = malloc(sizeof(struct mux_connection));
	memset(conn, 0, sizeof(struct mux_connection));

	conn->dev = dev;
	conn->client = client;
	conn->state = CONN_CONNECTING;
	conn->sport = sport;
	conn->dport = dport;
	conn->tx_seq = 0;
	conn->tx_ack = 0;
	conn->tx_acked = 0;
	conn->tx_win = 131072;
	conn->rx_recvd = 0;
	conn->flags = 0;
	conn->max_payload = USB_MTU - sizeof(struct mux_header) - sizeof(struct tcphdr);
	conn->rtx_size = mux_rtx_size();

	conn->ob_buf = malloc(CONN_OUTBUF_SIZE);
	conn->ob_capacity = CONN_OUTBUF_SIZE;
	conn->ib_buf = malloc(CONN_INBUF_SIZE);
	conn->ib_capacity = CONN_INBUF_SIZE;
	conn->ib_size = 0;

	mux_dump_open(conn);

	int res;

	res = send_tcp(conn, TH_SYN, NULL, 0);
	if(res < 0) {
		usbmuxd_log(LL_ERROR, "Error sending TCP SYN to device %d (%d->%d)", dev->id, sport, dport);
		free(conn->ib_buf);
		free(conn->ob_buf);
		free(conn);
		return -RESULT_CONNREFUSED; //bleh
	}
	collection_add(&dev->connections, conn);
	return 0;
}

/* mBoot: which port a liveness probe opens.
 *
 * 62078 is the restore daemon, which is the service this attempt keeps using and the one
 * whose connection stops moving; the point of the probe is to ask the same listener from
 * a second socket whether the trouble is that listener or the socket that stopped.
 * MBOOT_MUX_LIVENESS_PORT overrides it (12346 for ASR, for instance). */
static uint16_t mux_liveness_port(void)
{
	const char *s = getenv("MBOOT_MUX_LIVENESS_PORT");
	return (s && atoi(s) > 0) ? (uint16_t)atoi(s) : 62078;
}

/* mBoot: open a second connection to the same device port while the first one is shut.
 *
 * Why: the fork that runs 217 through 226 leave open. Run 219 showed the guest answering
 * a control transfer on endpoint 0 for 210 seconds of silence on every connection, which
 * rules the USB link out but says nothing about its TCP stack: an endpoint 0 answer needs
 * no TCP at all. Run 221 showed the device's own reset naming as its expectation exactly
 * the next byte this host had sent, so the bytes arrived and were consumed. Run 226 sent
 * 4.08 GB on the ASR connection without one stall line and let that connection close
 * normally, and eleven minutes later the restore daemon's connection stopped in the old
 * shape - one window outstanding, one overshoot granted, then silence in both directions.
 * So a connection of this guest can carry four gigabytes and a connection of this guest
 * can die at sixty-four kilobytes, and nothing seen so far distinguishes them.
 *
 * A new connection does. If a fresh SYN to the same port is answered with SYN+ACK while
 * the old socket sits shut, then the TCP stack, the mux layer and that listener are all
 * running and the stopped socket is stopped in whatever thread owns it - blocked on a
 * service call or a write of its own, not on the link. If nothing answers, the TCP path
 * itself is gone and every byte-level experiment on the stalled socket is wasted effort.
 * MBOOT_MUX_LIVENESS_CONNECT=1 turns this on (off by default: it opens a socket on the
 * guest, which is not a thing to do casually), MBOOT_MUX_LIVENESS_PORT says which port
 * (62078, the restore daemon, by default). */
static void mux_liveness_probe(struct mux_device *dev, uint64_t ct)
{
	static int enabled = -1;
	struct mux_connection *probe = NULL;
	int stalled = 0;
	uint16_t stuck_port = 0, stuck_for = 0;

	if(enabled < 0) {
		const char *s = getenv("MBOOT_MUX_LIVENESS_CONNECT");
		enabled = (s && strcmp(s, "0") != 0);
	}
	if(!enabled || dev->state != MUXDEV_ACTIVE)
		return;

	/* One probe in flight. Its answer is the whole point, so retire it slowly enough to
	 * see what the device does with it. */
	if(dev->liveness_probe_at) {
		FOREACH(struct mux_connection *conn, &dev->connections) {
			if(!conn->client && conn->dport == dev->liveness_port)
				probe = conn;
		} ENDFOREACH
		if(!probe) {
			dev->liveness_probe_at = 0;
			return;
		}
		if(probe->state == CONN_REFUSED || probe->state == CONN_DEAD) {
			usbmuxd_log(LL_INFO, "mux liveness: device %d refused a new connection to port %u "
					"while another connection is shut: the listener itself is gone", dev->id,
					(unsigned)dev->liveness_port);
			connection_teardown(probe);
			dev->liveness_probe_at = 0;
			return;
		}
		if(probe->state == CONN_CONNECTED) {
			usbmuxd_log(LL_INFO, "mux liveness: device %d answered the SYN for port %u with "
					"SYN+ACK and acknowledged it: its TCP stack, its mux layer and that "
					"listener are all alive, so the connection that stopped is stopped in "
					"whatever owns it and not in the link", dev->id,
					(unsigned)dev->liveness_port);
			connection_teardown(probe);
			dev->liveness_probe_at = 0;
			return;
		}
		if(ct - dev->liveness_probe_at > 15000) {
			usbmuxd_log(LL_INFO, "mux liveness: device %d did not answer the SYN for port %u "
					"in 15s: while one connection is shut nothing on the device will take "
					"another", dev->id, (unsigned)dev->liveness_port);
			connection_teardown(probe);
			dev->liveness_probe_at = 0;
			return;
		}
		return;
	}

	FOREACH(struct mux_connection *conn, &dev->connections) {
		if(conn->client && conn->state == CONN_CONNECTED && conn->mux_stalled_since &&
				(ct - conn->mux_stalled_since) >= 15000) {
			stalled = 1;
			stuck_port = conn->dport;
			stuck_for = (uint16_t)((ct - conn->mux_stalled_since) / 1000);
		}
	} ENDFOREACH
	if(!stalled)
		return;
	if(dev->liveness_at && ct - dev->liveness_at < 30000)
		return;

	dev->liveness_at = ct;
	dev->liveness_port = mux_liveness_port();
	dev->liveness_probe_at = ct;
	/* Not device_start_connect() from here: the sweep holds device_list_mutex and
	 * that function takes it again. Run 228 found out by standing still: the probe
	 * line appeared and nothing after it ever did, and gdb found the main loop
	 * parked on that same mutex at get_mux_device_for_id (device.c:956) with every
	 * worker idle behind it - so no probe byte, no resend and no SYN ever reached
	 * the bus, and the answer this probe was built to read could not arrive. The
	 * request is recorded here and served by device_service_liveness() from the
	 * caller, outside the lock. */
	dev->liveness_request = dev->liveness_port;
	usbmuxd_log(LL_INFO, "mux liveness: port %u of device %d has not moved for %us, so open a "
			"second connection to port %u of the same device and ask whether its TCP stack "
			"will take a new socket at all", (unsigned)stuck_port, dev->id,
			(unsigned)stuck_for, (unsigned)dev->liveness_port);
}

/**
 * Examine the state of a connection's buffers and
 * update all connection flags and masks accordingly.
 * Does not do I/O.
 *
 * @param conn The connection to update.
 */
/* mBoot: how much of the device's announced window to allow on the wire at once.
 * MBOOT_MUX_WINDOW_CAP=N clamps the window we spend against to N bytes, which keeps
 * that many bytes of the device's receive pool permanently empty. Runs 215 through 220
 * all end the same way, at wildly different amounts of payload: the device's window
 * closes to exactly the amount we have outstanding, its block traffic stops in the same
 * millisecond, and it never speaks on any connection again - while still answering a
 * control transfer on endpoint 0 (run 219, 210 seconds into the silence). Resending at
 * the number it last acknowledged changes nothing whether the resend is 6 MB (run 217)
 * or 4 KiB (run 220), so its receive path is not merely confused about where the stream
 * stands: it has stopped taking segments at all. What a fixed-pool stack does when its
 * pool fills with data its consumer has not taken is drop further segments without
 * acknowledgement, and it advertises a window that never shrinks, so neither end can
 * tell. This cap is the one experiment that does not need to know which end is at
 * fault: it keeps the pool from ever filling, and if the freeze moves or goes away then
 * the pool filling was the trigger. */
static uint32_t mux_window_cap(void)
{
	static int cached = -1;
	if(cached < 0) {
		const char *s = getenv("MBOOT_MUX_WINDOW_CAP");
		cached = (s && atoi(s) > 0) ? atoi(s) : 0;
	}
	return (uint32_t)cached;
}

/* mBoot: run 221 caught this peer consuming far ahead of its acknowledgements. The
 * connection had stopped with our seq at 36338 and the device's acknowledgement still at
 * 3570 - 32768 bytes behind - and the device's own reset reason named the number it was
 * waiting for: `handleMuxTCPInput th.th_seq = 32242, expected 36338`, which is exactly
 * our next byte. It had taken everything we ever sent and its acknowledgement was one
 * window behind that. So `tx_seq - rx_ack` is not a measure of what this peer has left
 * in its buffer; it is a measure of how little it has bothered to report, and charging
 * the announced window against it closes a window the device never closed. That is the
 * shape of the freeze in runs 215, 216, 217 and 219: outstanding_unacked equal to
 * peer_window, sendable=0, the pump stopped by our own arithmetic, the device asking for
 * the very byte we are refusing to send (run 219's liveness probe found it alive and
 * servicing endpoint 0 for 210 seconds afterwards, so it is not wedged).
 *
 * MBOOT_MUX_BREAK_WINDOW=1 feeds it anyway. Once a shut connection has gone unanswered
 * through three persist probes, hand out room past the announced window - one segment
 * per unanswered ask, capped at one announced window of overshoot - and reset the grant
 * when the device credits the probe, which is its way of saying the pool has room. The
 * overshoot is bounded, it only ever engages on a connection that has stopped, and it
 * never sends a byte below the peer's expectation, which is the one thing this peer has
 * ever reset a connection for. */
static int mux_break_window(void)
{
	static int cached = -1;
	if(cached < 0) {
		const char *s = getenv("MBOOT_MUX_BREAK_WINDOW");
		cached = (s && !strcmp(s, "0")) ? 0 : (s ? 1 : 0);
	}
	return cached;
}

static void update_connection(struct mux_connection *conn)
{
	uint32_t sent = conn->tx_seq - conn->rx_ack;
	/* mBoot: how much of the device's window is ours to use.
	 *
	 * The arithmetic above charges the device for every byte we have put on the wire
	 * that it has not acknowledged. For this device that is wrong, and run 210 caught
	 * it in the act: its payload connection ran at about 60 MB/s with the device's
	 * window sitting at 114688 and the unacknowledged count chasing it, and when the
	 * connection was reset the device's own reason string named 1756321709 as the
	 * number it was waiting for - which is our tx_seq, so it had taken every byte we
	 * had ever sent and its ACK was 114688 behind that. Measuring 24205 packets of
	 * that one connection says the same thing statistically: window plus
	 * unacknowledged clusters at 131072 and 147348, the device's receive pool, and its
	 * window arrives in 16 KiB fractions of that pool (512, 448, 384, 320, 256, 191,
	 * 129, 70, 64 in the 256-byte units the header carries). A byte we have sent and
	 * not been told about is therefore not necessarily a byte occupying its buffer, and
	 * charging it for one closes a window the device never closed.
	 *
	 * That is the shape runs 197, 199, 201 and 208 froze in - peer_window equal to
	 * outstanding_unacked, sendable=0, and 273 bare ACKs answered with silence in run
	 * 201 - read at the time as a hole in the sequence numbers, because a shut window
	 * with everything unacknowledged is exactly what a hole looks like under this
	 * arithmetic. There was no hole; the pump had stopped itself while the device still
	 * had room, and this device does not volunteer an update until it is given
	 * something (see device_ask_for_window).
	 *
	 * The pool model says what to subtract instead. Bytes of ours sitting in the
	 * device's pool are `pool - window`, so the room to send is the announced window,
	 * and the bound that keeps the pool from overflowing is `pool - sent`: take the
	 * smaller of the two. Run 210's fatal instant, window 114688 with 114688
	 * unacknowledged against a 131072-byte pool, is then 16384 bytes of room rather
	 * than the upstream zero - the pump keeps moving, and the device's next ACK opens
	 * more (it acknowledged as its asr consumed, 24017 times in that run). Where this
	 * stack has itself skipped sequence numbers (rtx_holes) the bytes the peer is
	 * missing are real, outstanding and ours to make good, so the upstream accounting
	 * stands there; MBOOT_MUX_SPEND_ANNOUNCEMENT=1 is what selects the other accounting now. */
	/* mBoot: the device's window is the room in its own receive pool, announced in
	 * updates, and the only quantity we may spend against. Upstream spends it instead
	 * against `tx_seq - rx_ack`, the bytes we have put on the wire that the device has
	 * not acknowledged - and on this peer that count is not what sits in its buffer. Run
	 * 210 is the run that said so: its last window updates went 17920 then 114688 with
	 * the ACK staying at 1756207021, the pool is 131072, and when the connection died the
	 * device's own reset said what it was waiting for - "handleMuxTCPInput th.th_seq =
	 * 1756207021, expected 1756321709", the second number being our tx_seq. It had taken
	 * every byte we had sent, including all 114688 we were treating as outstanding, and
	 * had announced 114688 of its pool free one packet earlier. Measuring 24205 packets
	 * of that one connection gives the same picture statistically: window plus
	 * unacknowledged clusters at 131072 and 147348, and the window arrives in 16 KiB
	 * fractions of the pool (512, 448, 384, 320, 256, 191, 129, 70, 64 in the 256-byte
	 * units the header carries). A byte we have sent and not been told about is therefore
	 * not a byte occupying its buffer, and charging it for one closes a window the device
	 * never closed.
	 *
	 * So spend the announcement, and re-spend only when the device changes it. That is
	 * self-bounding without a second cap: its occupancy is pool-window, we add at most
	 * window, so the pool cannot be overrun. A window that repeats with a moving ACK is
	 * the same announcement, not a fresh one. Runs 197, 199, 201 and 208 froze in exactly
	 * the shape upstream produces - peer_window equal to outstanding_unacked, sendable=0,
	 * and in run 201 273 bare ACKs answered with silence over 26 minutes - and it was read
	 * at the time as a hole in the sequence numbers, because a shut window with everything
	 * unacknowledged is what a hole looks like under that arithmetic. There was no hole;
	 * the pump had stopped itself while the device was still asking for payload.
	 *
	 * Run 213 tried spending the announcement, and stopped the pump a second way. It got
	 * further than any run before it: the firmware phase went across on connection 4->62078,
	 * the ASR connection 5->12346 opened, 245761 bytes of payload went, and then both
	 * connections fell silent at the same instant -
	 *
	 *   mux stall: connection 4->62078 ... has not moved for 85s: sendable=0
	 *   outstanding_unacked=32912 peer_window=98304
	 *
	 * A window of 98304 with 32912 unacknowledged is 65392 bytes of room under any
	 * arithmetic that subtracts what is on the wire, and spending the announcement reported
	 * none. The reason is that a device which consumes, acknowledges, and leaves its window
	 * field unchanged is the ordinary case rather than the pathological one: its socket
	 * buffer drains back to the same free amount, the window repeats, and `tx_spent` - which
	 * comes down only when the device changes its announcement, never when it acknowledges -
	 * climbs past it. The pump closed a door the device had never shut, and the deadlock
	 * showed up in the shim's own warning: the device's last IN poll, `usb -> req in
	 * ep=0x81 len=16384` at 09:26:58, was still unanswered five and a half minutes later
	 * (`ep=0x81 IN transfer of 16384 bytes still waiting after 235000ms`) while the device
	 * went on writing 36-byte acknowledgements to us which the shim took and this side had
	 * no room to answer. So the announcement is not the budget. MBOOT_MUX_SPEND_ANNOUNCEMENT=1
	 * puts it back.
	 *
	 * Where this stack has itself skipped sequence numbers (rtx_holes) the bytes the peer is
	 * missing are real, outstanding and ours to make good, and the accounting below is the
	 * same either way. */
	if(mux_spend_announcement() && conn->rtx_holes == 0) {
		uint32_t announced = conn->rx_announced;
		conn->sendable = (announced > conn->tx_spent) ? announced - conn->tx_spent : 0;
	} else {
		uint32_t win = conn->rx_win;
		uint32_t cap = mux_window_cap();
		if(cap && win > cap)
			win = cap;
		if(mux_break_window() && conn->mux_probe_pending && conn->mux_probes >= 3) {
			uint32_t over = (uint32_t)conn->mux_probes * conn->max_payload;
			if(over > conn->rx_win)
				over = conn->rx_win;
			if(over > conn->over_room) {
				conn->over_room = over;
				usbmuxd_log(LL_INFO, "mux overshoot: granting %u bytes past the announced window of "
					"connection %u->%u; our seq=%u and the device's acknowledgement is %u behind it",
					over, conn->sport, conn->dport, conn->tx_seq, conn->tx_seq - conn->rx_ack);
			}
			win += conn->over_room;
		}
		conn->sendable = (win > sent) ? win - sent : 0;
	}

	if(conn->sendable > conn->ob_capacity)
		conn->sendable = conn->ob_capacity;
	if(conn->sendable > conn->max_payload)
		conn->sendable = conn->max_payload;

	if(conn->sendable > 0)
		conn->events |= POLLIN;
	else
		conn->events &= ~POLLIN;

	if(conn->ib_size)
		conn->events |= POLLOUT;
	else
		conn->events &= ~POLLOUT;

	if(conn->tx_acked != conn->tx_ack)
		conn->flags |= CONN_ACK_PENDING;
	else
		conn->flags &= ~CONN_ACK_PENDING;

	usbmuxd_log(LL_SPEW, "update_connection: sendable %d, events %d, flags %d", conn->sendable, conn->events, conn->flags);
	if(conn->client)
		client_set_events(conn->client, conn->events);
}

static int send_tcp_ack(struct mux_connection *conn)
{
	mux_pkt_kind = 3;	/* a bare acknowledgement: no payload, so nothing else records it */
	if(send_tcp(conn, TH_ACK, NULL, 0) < 0) {
		usbmuxd_log(LL_ERROR, "Error sending TCP ACK (%d->%d)", conn->sport, conn->dport);
		connection_teardown(conn);
		return -1;
	}

	update_connection(conn);

	return 0;
}

/**
 * Flush input and output buffers for a client connection.
 *
 * @param device_id Numeric id for the device.
 * @param client The client to flush buffers for.
 * @param events event mask for the client. POLLOUT means that
 *   the client is ready to receive data, POLLIN that it has
 *   data to be read (and send along to the device).
 */
void device_client_process(int device_id, struct mux_client *client, short events)
{
	mutex_lock(&device_list_mutex);
	struct mux_connection *conn = get_mux_connection(device_id, client);
	mutex_unlock(&device_list_mutex);
	if(!conn) {
		usbmuxd_log(LL_WARNING, "Could not find connection for device %d client %p", device_id, client);
		return;
	}
	usbmuxd_log(LL_SPEW, "device_client_process (%d)", events);

	int res;
	int size;
	if((events & POLLOUT) && conn->ib_size > 0) {
		// Client is ready to receive data, send what we have
		// in the client's connection buffer (if there is any)
		size = client_write(conn->client, conn->ib_buf, conn->ib_size);
		if(size <= 0) {
			usbmuxd_log(LL_DEBUG, "error writing to client (%d)", size);
			connection_teardown(conn);
			return;
		}
		conn->tx_ack += size;
		if(size == (int)conn->ib_size) {
			conn->ib_size = 0;
		} else {
			conn->ib_size -= size;
			memmove(conn->ib_buf, conn->ib_buf + size, conn->ib_size);
		}
	}
	if((events & POLLIN) && conn->sendable > 0) {
		// There is inbound trafic on the client socket,
		// convert it to tcp and send to the device
		// (if the device's input buffer is not full)
		size = client_read(conn->client, conn->ob_buf, conn->sendable);
		if(size <= 0) {
			if (size < 0) {
				usbmuxd_log(LL_DEBUG, "error reading from client (%d)", size);
			}
			connection_teardown(conn);
			return;
		}
		res = send_tcp(conn, TH_ACK, conn->ob_buf, size);
		if(res < 0) {
			connection_teardown(conn);
			return;
		}
		mux_dump_capture(conn, 1, conn->tx_seq, conn->ob_buf, size);
		conn->tx_seq += size;
	}

	update_connection(conn);
}

/**
 * Copy a payload to a connection's in-buffer and
 * set the POLLOUT event mask on the connection so
 * the next main_loop iteration will dispatch the
 * buffer if the connection socket is writable.
 *
 * Connection buffers are flushed in the
 * device_client_process() function.
 *
 * @param conn The connection to add incoming data to.
 * @param payload Payload to prepare for writing.
 *   The payload will be copied immediately so you are
 *   free to alter or free the payload buffer when this
 *   function returns.
 * @param payload_length number of bytes to copy from from
 *   the payload.
 */
static void connection_device_input(struct mux_connection *conn, unsigned char *payload, uint32_t payload_length)
{
	if((conn->ib_size + payload_length) > conn->ib_capacity) {
		usbmuxd_log(LL_ERROR, "Input buffer overflow on device %d connection %d->%d (space=%d, payload=%d)", conn->dev->id, conn->sport, conn->dport, conn->ib_capacity-conn->ib_size, payload_length);
		connection_teardown(conn);
		return;
	}
	memcpy(conn->ib_buf + conn->ib_size, payload, payload_length);
	conn->ib_size += payload_length;
	conn->rx_recvd += payload_length;
	mux_dump_capture(conn, 0, conn->rx_recvd - payload_length, payload, payload_length);
	update_connection(conn);
}

void device_abort_connect(int device_id, struct mux_client *client)
{
	struct mux_connection *conn = get_mux_connection(device_id, client);
	if (conn) {
		conn->client = NULL;
		connection_teardown(conn);
	} else {
		usbmuxd_log(LL_WARNING, "Attempted to abort for nonexistent connection for device %d", device_id);
	}
}

static void device_version_input(struct mux_device *dev, struct version_header *vh)
{
	if(dev->state != MUXDEV_INIT) {
		usbmuxd_log(LL_WARNING, "Version packet from already initialized device %d", dev->id);
		return;
	}
	vh->major = ntohl(vh->major);
	vh->minor = ntohl(vh->minor);
	if(vh->major != 2 && vh->major != 1) {
		usbmuxd_log(LL_ERROR, "Device %d has unknown version %d.%d", dev->id, vh->major, vh->minor);
		mutex_lock(&device_list_mutex);
		collection_remove(&device_list, dev);
		mutex_unlock(&device_list_mutex);
		free(dev);
		return;
	}
	dev->version = vh->major;

	if (dev->version >= 2) {
		send_packet(dev, MUX_PROTO_SETUP, NULL, "\x07", 1);
	}

	usbmuxd_log(LL_NOTICE, "Connected to v%d.%d device %d on location 0x%x with serial number %s", dev->version, vh->minor, dev->id, usb_get_location(dev->usbdev), usb_get_serial(dev->usbdev));
	dev->state = MUXDEV_ACTIVE;
	collection_init(&dev->connections);
	struct device_info info;
	info.id = dev->id;
	info.location = usb_get_location(dev->usbdev);
	info.serial = usb_get_serial(dev->usbdev);
	info.pid = usb_get_pid(dev->usbdev);
	info.speed = usb_get_speed(dev->usbdev);
	preflight_worker_device_add(&info);
}

static void device_control_input(struct mux_device *dev, unsigned char *payload, uint32_t payload_length)
{
	if (payload_length > 0) {
		switch (payload[0]) {
		case 3:
			if (payload_length > 1) {
				usbmuxd_log(LL_ERROR, "Device %d: ERROR: %.*s", dev->id, payload_length-1, payload+1);
			} else {
				usbmuxd_log(LL_ERROR, "%s: Device %d: Got device error payload with empty message", __func__, dev->id);
			}
			break;
		case 5:
			if (payload_length > 1) {
				usbmuxd_log(LL_WARNING, "Device %d: WARNING: %.*s", dev->id, payload_length-1, payload+1);
			} else {
				usbmuxd_log(LL_WARNING, "%s: Device %d: Got payload type %d with empty message", __func__, dev->id, payload[0]);
			}
			break;
		case 7:
			if (payload_length > 1) {
				usbmuxd_log(LL_INFO, "Device %d: %.*s", dev->id, payload_length-1, payload+1);
			} else {
				usbmuxd_log(LL_WARNING, "%s: Device %d: Got payload type %d with empty message", __func__, dev->id, payload[0]);
			}
			break;
		default:
			usbmuxd_log(LL_WARNING, "%s: Device %d: Got unhandled payload type %d: %.*s", __func__, dev->id, payload[0], payload_length-1, payload+1);
			break;
		}
	} else {
		usbmuxd_log(LL_WARNING, "%s: Got a type 1 packet without payload for device %d", __func__, dev->id);
	}
}

/**
 * Handle an incoming TCP packet from the device.
 *
 * @param dev The device handle TCP input on.
 * @param th Pointer to the TCP header struct.
 * @param payload Payload data.
 * @param payload_length Number of bytes in payload.
 */
static void device_tcp_input(struct mux_device *dev, struct tcphdr *th, unsigned char *payload, uint32_t payload_length)
{
	uint16_t sport = ntohs(th->th_dport);
	uint16_t dport = ntohs(th->th_sport);
	struct mux_connection *conn = NULL;

	usbmuxd_log(LL_DEBUG, "[IN] dev=%d sport=%d dport=%d seq=%d ack=%d flags=0x%x window=%d[%d] len=%d",
		dev->id, dport, sport, ntohl(th->th_seq), ntohl(th->th_ack), th->th_flags, ntohs(th->th_win) << 8, ntohs(th->th_win), payload_length);

	if(dev->state != MUXDEV_ACTIVE) {
		usbmuxd_log(LL_ERROR, "Received TCP packet from device %d but the device isn't active yet, discarding", dev->id);
		return;
	}

	// Find the connection on this device that has the right sport and dport
	FOREACH(struct mux_connection *lconn, &dev->connections) {
		if(lconn->sport == sport && lconn->dport == dport) {
			conn = lconn;
			break;
		}
	} ENDFOREACH

	if(!conn) {
		if(!(th->th_flags & TH_RST)) {
			usbmuxd_log(LL_INFO, "No connection for device %d incoming packet %d->%d", dev->id, dport, sport);
			if(send_anon_rst(dev, sport, dport, ntohl(th->th_seq)) < 0)
				usbmuxd_log(LL_ERROR, "Error sending TCP RST to device %d (%d->%d)", dev->id, sport, dport);
		}
		return;
	}

	conn->rx_seq = ntohl(th->th_seq);
	uint32_t prior_ack = conn->rx_ack;
	uint32_t prior_win = conn->rx_win;
	conn->rx_ack = ntohl(th->th_ack);
	conn->rx_win = ntohs(th->th_win) << 8;
	if(conn->rx_win > conn->rx_win_max)
		conn->rx_win_max = conn->rx_win;

	/* mBoot: a changed window is a new announcement of room in the device's pool, and
	 * the only thing that re-opens our allowance (see update_connection). A window that
	 * merely repeats is the same announcement: spending it twice would fill the pool
	 * over. */
	if(conn->rx_win != prior_win) {
		conn->rx_announced = conn->rx_win;
		conn->tx_spent = 0;
	}

	/* mBoot: what the device's ACK means for the repair buffer.
	 *
	 * An ACK that moves forward releases the bytes it covered: the device has them,
	 * so they are no longer ours to give back. It also resets the retransmission
	 * backoff, because the stream is moving.
	 *
	 * An ACK that does not move, on a connection that has bytes outstanding, is the
	 * device saying it still wants the byte at rx_ack - the fastest signal there is
	 * that a segment is missing. Repair then goes out immediately rather than on the
	 * timer, rate-limited to once a second so a device that dup-ACKs every
	 * retransmission cannot drive a loop.
	 *
	 * Run 210 showed that is the wrong reading of a still ACK on this peer, and the
	 * counterexample is in the shape of the packet: a real duplicate acknowledgement
	 * repeats the ACK *and* the window, while this pair -
	 *   [IN] ack=1756207021 window=17920
	 *   [IN] ack=1756207021 window=114688
	 *   mux repair: ... acknowledged seq=1756207021 again ... retransmitting now
	 * - is the device enlarging its window for bytes it has and has merely not
	 * reported yet. There were 692 such arms in run 210, all of them window updates,
	 * and the one that reached the wire reset the connection 25 ms later. So arm only
	 * on a genuine duplicate, ACK and window both unchanged, and even then the resend
	 * has to clear the hole test inside device_repair_stream() before it goes out. */
	if(conn->rx_ack != prior_ack) {
		if(conn->rtx_ready && conn->rx_ack > conn->rtx_first) {
			/* The peer acknowledged bytes we still held: it has them. Counting that
			 * is what makes "this stream has a hole" a checked fact rather than a
			 * guess (see rtx_consumed). */
			conn->rtx_consumed += conn->rx_ack - conn->rtx_first;
			conn->rtx_first = conn->rx_ack;
		}
		conn->mux_repairs = 0;
		conn->mux_repair_at = 0;
	} else if(conn->rx_win == prior_win && conn->tx_seq > conn->rx_ack &&
			mstime64() - conn->mux_repaired_at >= mux_rtx_ms()) {
		usbmuxd_log(LL_INFO, "mux repair: device %d acknowledged seq=%u again on connection %u->%u with "
			"%u bytes outstanding, which means it is missing bytes at that number; retransmitting now",
			conn->dev->id, conn->rx_ack, conn->sport, conn->dport, conn->tx_seq - conn->rx_ack);
		conn->mux_repair_at = mstime64();
		conn->mux_repair_ack = conn->rx_ack;
	}

	/* A probe the device has taken is no longer a probe: note it, so the next ask
	 * puts a new byte in play instead of resending one it already has. */
	if(conn->mux_probe_pending && conn->rx_ack > conn->mux_probe_seq) {
		usbmuxd_log(LL_INFO, "mux probe: device %d took the probe byte at seq=%u of connection %u->%u; "
			"its window is now %u", conn->dev->id, conn->mux_probe_seq, conn->sport, conn->dport, conn->rx_win);
		conn->mux_probe_pending = 0;
		conn->mux_probes = 0;
		if(conn->over_room) {
			usbmuxd_log(LL_INFO, "mux overshoot: connection %u->%u credited the probe, the room handed "
				"out past its window (%u bytes) goes back to zero", conn->sport, conn->dport, conn->over_room);
			conn->over_room = 0;
		}
	}

	if(th->th_flags & TH_RST) {
		char *buf = malloc(payload_length+1);
		memcpy(buf, payload, payload_length);
		if(payload_length && (buf[payload_length-1] == '\n'))
			buf[payload_length-1] = 0;
		buf[payload_length] = 0;
		/* The payload that rides along with a device-originated RST is the guest's
		 * explanation of why it tore the session down, which on this guest is the
		 * only statement about its own side of a reset we ever get. Printing it with
		 * %s showed up empty in every run so far (install-run30 had 32 bytes of it),
		 * so dump it as hex next to the text: printable or not, the bytes are the
		 * evidence, and guessing whether it is text is not an experiment. */
		{
			char hex[payload_length*2+1];
			hex[0] = 0;
			for(unsigned i = 0; i < payload_length; i++)
				snprintf(hex + i*2, 3, "%02x", (unsigned char)buf[i]);
			usbmuxd_log(LL_INFO, "RST reason: [%u bytes] <%s> | %s",
					payload_length, buf, hex);
		}
		free(buf);
	}

	if(conn->state == CONN_CONNECTING) {
		if(th->th_flags != (TH_SYN|TH_ACK)) {
			if(th->th_flags & TH_RST)
				conn->state = CONN_REFUSED;
			usbmuxd_log(LL_INFO, "Connection refused by device %d (%d->%d)", dev->id, sport, dport);
			connection_teardown(conn); //this also sends the notification to the client
		} else {
			conn->tx_seq++;
			conn->tx_ack++;
			conn->rx_recvd = conn->rx_seq;
			if(send_tcp(conn, TH_ACK, NULL, 0) < 0) {
				usbmuxd_log(LL_ERROR, "Error sending TCP ACK to device %d (%d->%d)", dev->id, sport, dport);
				connection_teardown(conn);
				return;
			}
			conn->state = CONN_CONNECTED;
			if(!conn->client) {
				/* A liveness probe (mux_liveness_probe) has no client and nothing to
				 * hand the answer to; the probe's own sweep reports and retires it. */
				usbmuxd_log(LL_INFO, "mux liveness: SYN+ACK from device %d port %u "
						"(their seq=%u window=%u) on probe connection %u->%u",
						dev->id, dport, th->th_seq, ntohs(th->th_win), sport, dport);
			} else {
				usbmuxd_log(LL_INFO, "Client connected to device %d (%d->%d)", dev->id, sport, dport);
				if(client_notify_connect(conn->client, RESULT_OK) < 0) {
					conn->client = NULL;
					connection_teardown(conn);
				}
			}
			update_connection(conn);
		}
	} else if(conn->state == CONN_CONNECTED) {
		if(th->th_flags != TH_ACK) {
			usbmuxd_log(LL_INFO, "Connection reset by device %d (%d->%d)", dev->id, sport, dport);
			if(th->th_flags & TH_RST)
				conn->state = CONN_DYING;
			connection_teardown(conn);
		} else {
			connection_device_input(conn, payload, payload_length);

			// Device likes it best when we are prompty ACKing data
			send_tcp_ack(conn);
		}
	}
}

/**
 * Take input data from the device that has been read into a buffer
 * and dispatch it to the right protocol backend (eg. TCP).
 *
 * @param usbdev
 * @param buffer
 * @param length
 */
void device_data_input(struct usb_device *usbdev, unsigned char *buffer, uint32_t length)
{
	struct mux_device *dev = NULL;
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *tdev, &device_list) {
		if(tdev->usbdev == usbdev) {
			dev = tdev;
			break;
		}
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);
	if(!dev) {
		usbmuxd_log(LL_WARNING, "Cannot find device entry for RX input from USB device %p on location 0x%x", usbdev, usb_get_location(usbdev));
		return;
	}

	if(!length)
		return;

	// sanity check (should never happen with current USB implementation)
	if((length > USB_MRU) || (length > DEV_MRU)) {
		usbmuxd_log(LL_ERROR, "Too much data received from USB (%d), file a bug", length);
		return;
	}

	usbmuxd_log(LL_SPEW, "Mux data input for device %p: %p len %d", dev, buffer, length);

	// handle broken up transfers
	if(dev->pktlen) {
		if((length + dev->pktlen) > DEV_MRU) {
			usbmuxd_log(LL_ERROR, "Incoming split packet is too large (%d so far), dropping!", length + dev->pktlen);
			dev->pktlen = 0;
			return;
		}
		memcpy(dev->pktbuf + dev->pktlen, buffer, length);
		struct mux_header *mhdr = (struct mux_header *)dev->pktbuf;
		if((length < USB_MRU) || (ntohl(mhdr->length) == (length + dev->pktlen))) {
			buffer = dev->pktbuf;
			length += dev->pktlen;
			dev->pktlen = 0;
			usbmuxd_log(LL_SPEW, "Gathered mux data from buffer (total size: %d)", length);
		} else {
			dev->pktlen += length;
			usbmuxd_log(LL_SPEW, "Appended mux data to buffer (total size: %d)", dev->pktlen);
			return;
		}
	} else {
		struct mux_header *mhdr = (struct mux_header *)buffer;
		if((length == USB_MRU) && (length < ntohl(mhdr->length))) {
			memcpy(dev->pktbuf, buffer, length);
			dev->pktlen = length;
			usbmuxd_log(LL_SPEW, "Copied mux data to buffer (size: %d)", dev->pktlen);
			return;
		}
	}

	struct mux_header *mhdr = (struct mux_header *)buffer;
	int mux_header_size = ((dev->version < 2) ? 8 : sizeof(struct mux_header));
	if(ntohl(mhdr->length) != length) {
		usbmuxd_log(LL_ERROR, "Incoming packet size mismatch (dev %d, expected %d, got %d)", dev->id, ntohl(mhdr->length), length);
		return;
	}

	struct tcphdr *th;
	unsigned char *payload;
	uint32_t payload_length;

	if (dev->version >= 2) {
		dev->rx_seq = ntohs(mhdr->rx_seq);
	}

	mux_pkt_capture(dev, 0, ntohl(mhdr->protocol), mhdr,
			(ntohl(mhdr->protocol) == MUX_PROTO_TCP &&
			 length >= (uint32_t)(mux_header_size + (int)sizeof(struct tcphdr))) ?
			(struct tcphdr *)((char*)mhdr + mux_header_size) : NULL,
			length,
			(ntohl(mhdr->protocol) == MUX_PROTO_TCP) ?
			(uint32_t)(length - mux_header_size - (int)sizeof(struct tcphdr)) : 0);

	switch(ntohl(mhdr->protocol)) {
		case MUX_PROTO_VERSION:
			if(length < (mux_header_size + sizeof(struct version_header))) {
				usbmuxd_log(LL_ERROR, "Incoming version packet is too small (%d)", length);
				return;
			}
			device_version_input(dev, (struct version_header *)((char*)mhdr+mux_header_size));
			break;
		case MUX_PROTO_CONTROL:
			payload = (unsigned char *)(mhdr+1);
			payload_length = length - mux_header_size;
			device_control_input(dev, payload, payload_length);
			break;
		case MUX_PROTO_TCP:
			if(length < (mux_header_size + sizeof(struct tcphdr))) {
				usbmuxd_log(LL_ERROR, "Incoming TCP packet is too small (%d)", length);
				return;
			}
			th = (struct tcphdr *)((char*)mhdr+mux_header_size);
			payload = (unsigned char *)(th+1);
			payload_length = length - sizeof(struct tcphdr) - mux_header_size;
			device_tcp_input(dev, th, payload, payload_length);
			break;
		default:
			usbmuxd_log(LL_ERROR, "Incoming packet for device %d has unknown protocol 0x%x)", dev->id, ntohl(mhdr->protocol));
			break;
	}

}

int device_add(struct usb_device *usbdev)
{
	int res;
	int id = get_next_device_id();
	struct mux_device *dev;
	usbmuxd_log(LL_NOTICE, "Connecting to new device on location 0x%x as ID %d", usb_get_location(usbdev), id);
	dev = malloc(sizeof(struct mux_device));
	dev->id = id;
	dev->usbdev = usbdev;
	dev->state = MUXDEV_INIT;
	dev->peer_tx_seen = 0;
	dev->peer_tx_seen_valid = 0;
	mux_pkt_open();
	dev->visible = 0;
	dev->next_sport = 1;
	dev->pktbuf = malloc(DEV_MRU);
	dev->pktlen = 0;
	dev->preflight_cb_data = NULL;
	dev->version = 0;
	struct version_header vh;
	vh.major = htonl(2);
	vh.minor = htonl(0);
	vh.padding = 0;
	if((res = send_packet(dev, MUX_PROTO_VERSION, &vh, NULL, 0)) < 0) {
		usbmuxd_log(LL_ERROR, "Error sending version request packet to device %d", id);
		free(dev->pktbuf);
		free(dev);
		return res;
	}
	mutex_lock(&device_list_mutex);
	collection_add(&device_list, dev);
	mutex_unlock(&device_list_mutex);
	return 0;
}

void device_remove(struct usb_device *usbdev)
{
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *dev, &device_list) {
		if(dev->usbdev == usbdev) {
			usbmuxd_log(LL_NOTICE, "Removed device %d on location 0x%x", dev->id, usb_get_location(usbdev));
			if(dev->state == MUXDEV_ACTIVE) {
				dev->state = MUXDEV_DEAD;
				FOREACH(struct mux_connection *conn, &dev->connections) {
					connection_teardown(conn);
				} ENDFOREACH
				client_device_remove(dev->id);
				collection_free(&dev->connections);
			}
			if (dev->preflight_cb_data) {
				preflight_device_remove_cb(dev->preflight_cb_data);
			}
			collection_remove(&device_list, dev);
			mutex_unlock(&device_list_mutex);
			free(dev->pktbuf);
			free(dev);
			return;
		}
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);

	usbmuxd_log(LL_WARNING, "Cannot find device entry while removing USB device %p on location 0x%x", usbdev, usb_get_location(usbdev));
}

void device_set_visible(int device_id)
{
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *dev, &device_list) {
		if(dev->id == device_id) {
			dev->visible = 1;
			break;
		}
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);
}

void device_set_preflight_cb_data(int device_id, void* data)
{
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *dev, &device_list) {
		if(dev->id == device_id) {
			dev->preflight_cb_data = data;
			break;
		}
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);
}

int device_get_count(int include_hidden)
{
	int count = 0;
	struct collection dev_list = {NULL, 0};
	mutex_lock(&device_list_mutex);
	collection_copy(&dev_list, &device_list);
	mutex_unlock(&device_list_mutex);

	FOREACH(struct mux_device *dev, &dev_list) {
		if((dev->state == MUXDEV_ACTIVE) && (include_hidden || dev->visible))
			count++;
	} ENDFOREACH

	collection_free(&dev_list);
	return count;
}

int device_get_list(int include_hidden, struct device_info **devices)
{
	int count = 0;
	struct collection dev_list = {NULL, 0};
	mutex_lock(&device_list_mutex);
	collection_copy(&dev_list, &device_list);
	mutex_unlock(&device_list_mutex);

	*devices = malloc(sizeof(struct device_info) * dev_list.capacity);
	struct device_info *p = *devices;

	FOREACH(struct mux_device *dev, &dev_list) {
		if((dev->state == MUXDEV_ACTIVE) && (include_hidden || dev->visible)) {
			p->id = dev->id;
			p->serial = usb_get_serial(dev->usbdev);
			p->location = usb_get_location(dev->usbdev);
			p->pid = usb_get_pid(dev->usbdev);
			p->speed = usb_get_speed(dev->usbdev);
			count++;
			p++;
		}
	} ENDFOREACH

	collection_free(&dev_list);

	return count;
}

int device_get_timeout(void)
{
	uint64_t oldest = (uint64_t)-1LL;
	int watch = 0;
	int hole = 0;
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *dev, &device_list) {
		if(dev->state == MUXDEV_ACTIVE) {
			FOREACH(struct mux_connection *conn, &dev->connections) {
				if((conn->state == CONN_CONNECTED) && (conn->flags & CONN_ACK_PENDING) && conn->last_ack_time < oldest)
					oldest = conn->last_ack_time;
				/* A connection that still has bytes the device has not taken wants to be
				 * looked at on a clock of seconds rather than 100: that is when the stall
				 * line and the sliding window of what we last sent get written out.
				 *
				 * Except when it is a hole. If the device owes us acknowledgements and its
				 * announced window covers none of the bytes outstanding, nothing more will
				 * be heard from that peer until we put a byte in front of it, which is a
				 * moment to wake up for rather than a moment to wait five seconds for. It is
				 * a statement about one connection's state and not a guess: sendable == 0
				 * with bytes outstanding is exactly the state runs 197 through 202 died in. */
				if((conn->state == CONN_CONNECTED) && (conn->tx_seq != conn->rx_ack)) {
					watch = 1;
					if(conn->sendable == 0 || conn->mux_repair_at)
						hole = 1;
				}
			} ENDFOREACH
		}
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);
	uint64_t ct = mstime64();
	int t;
	if((int64_t)oldest == -1LL)
		t = 100000; //meh
	else if((ct - oldest) > ACK_TIMEOUT)
		t = 0;
	else
		t = ACK_TIMEOUT - (ct - oldest);
	if(watch && t > 5000)
		t = 5000;
	/* A hole is worth waking up for, and worth waking up for quickly: run 203's
	 * payload crawled because every retransmission waited on that five-second cap. */
	if(hole) {
		uint64_t rtx = mux_rtx_ms();
		if(rtx && (uint64_t)t > rtx)
			t = (int)rtx;
	}
	return t;
}

void device_service_liveness(void)
{
	/* Connect requests recorded by the sweep are run here, outside
	 * device_list_mutex, because device_start_connect() takes that lock (see
	 * mux_liveness_probe and run 228). */
	struct { int id; uint16_t port; } want[8];
	int n = 0;
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *dev, &device_list) {
		if(dev->state == MUXDEV_ACTIVE && dev->liveness_request) {
			if(n < (int)(sizeof want / sizeof want[0])) {
				want[n].id = dev->id;
				want[n].port = dev->liveness_request;
				n++;
			}
			dev->liveness_request = 0;
		}
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);
	for(int i = 0; i < n; i++) {
		if(device_start_connect(want[i].id, want[i].port, NULL) != 0) {
			usbmuxd_log(LL_INFO, "mux liveness: could not send the SYN for port %u of device %d",
					(unsigned)want[i].port, want[i].id);
		}
	}
}

void device_check_timeouts(void)
{
	uint64_t ct = mstime64();
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *dev, &device_list) {
		if(dev->state == MUXDEV_ACTIVE) {
			FOREACH(struct mux_connection *conn, &dev->connections) {
				if((conn->state == CONN_CONNECTED) &&
						(conn->flags & CONN_ACK_PENDING) &&
						(ct - conn->last_ack_time) > ACK_TIMEOUT) {
					usbmuxd_log(LL_DEBUG, "Sending ACK due to expired timeout (%" PRIu64 " -> %" PRIu64 ")", conn->last_ack_time, ct);
					send_tcp_ack(conn);
				}
				/* The tap and the stall note. A connection that has stopped has to
				 * say so on its own: nothing else in this loop runs for a connection
				 * whose peer went quiet, and without it the first sign of a freeze is
				 * whatever the client library's own timeout happens to be. */
				if(conn->state == CONN_CONNECTED && conn->client) {
					mux_report_stall(conn, ct);
					/* Repair first: if the device owes us ACKs, hand it back the bytes
					 * it is missing (which is also the only ask TCP answers). With
					 * nothing outstanding and a zero window, it falls through to the
					 * persist probe. */
					device_repair_stream(conn, ct);
					if(conn->mux_dump_to && conn->mux_ring_len && (ct - conn->mux_flushed_at) > 5000)
						mux_dump_flush(conn);
				}
			} ENDFOREACH
			mux_liveness_probe(dev, ct);
		}
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);
}

void device_init(void)
{
	usbmuxd_log(LL_DEBUG, "device_init");
	collection_init(&device_list);
	mutex_init(&device_list_mutex);
	next_device_id = 1;
}

void device_kill_connections(void)
{
	usbmuxd_log(LL_DEBUG, "device_kill_connections");
	FOREACH(struct mux_device *dev, &device_list) {
		if(dev->state != MUXDEV_INIT) {
			FOREACH(struct mux_connection *conn, &dev->connections) {
				connection_teardown(conn);
			} ENDFOREACH
		}
	} ENDFOREACH
	// give USB a while to send the final connection RSTs and the like
	usb_process_timeout(100);
}

void device_shutdown(void)
{
	usbmuxd_log(LL_DEBUG, "device_shutdown");
	mutex_lock(&device_list_mutex);
	FOREACH(struct mux_device *dev, &device_list) {
		FOREACH(struct mux_connection *conn, &dev->connections) {
			connection_teardown(conn);
		} ENDFOREACH
		collection_free(&dev->connections);
		collection_remove(&device_list, dev);
		free(dev);
	} ENDFOREACH
	mutex_unlock(&device_list_mutex);
	mutex_destroy(&device_list_mutex);
	collection_free(&device_list);
}
