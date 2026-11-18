/*
 * asr.c
 * Functions for handling asr connections
 *
 * Copyright (c) 2010-2012 Martin Szulecki. All Rights Reserved.
 * Copyright (c) 2012 Nikias Bassen. All Rights Reserved.
 * Copyright (c) 2010 Joshua Hill. All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <libimobiledevice/libimobiledevice.h>

#include <libimobiledevice-glue/sha.h>

#include "asr.h"
#include "idevicerestore.h"
#include "common.h"
#include "ipsw.h"

#define ASR_VERSION 1
#define ASR_STREAM_ID 1
#define ASR_BUFFER_SIZE 65536
#define ASR_FEC_SLICE_STRIDE 40
#define ASR_PACKETS_PER_FEC 25
#define ASR_PAYLOAD_PACKET_SIZE 1450
#define ASR_PAYLOAD_CHUNK_SIZE 131072
#define ASR_CHECKSUM_CHUNK_SIZE 131072

/* HengeVM: how long one wait for the device's side of the ASR conversation may
   take. Upstream ends up in libusbmuxd's usbmuxd_recv(), which gives up after
   5 s; that is a timeout tuned for a phone on a USB port. Here the peer is a
   whole macOS guest emulated in software, and its asr has to be forked, run
   and reach its listen socket before it writes the Initiate greeting - under
   TCG that comfortably exceeds 5 s (run 198 died exactly there: the
   connection opened, the guest answered nothing for 5 s, we treated that as
   an error and tore the connection down). MBOOT_ASR_RECV_MS overrides. */
#define ASR_RECV_TIMEOUT_MS 300000

static unsigned int asr_recv_timeout_ms(void)
{
	const char *env = getenv("MBOOT_ASR_RECV_MS");
	if (env && *env) {
		int ms = atoi(env);
		if (ms >= 0) {
			return (unsigned int)ms;
		}
	}
	return ASR_RECV_TIMEOUT_MS;
}

int asr_open_with_timeout(idevice_t device, asr_client_t* asr, uint16_t port)
{
	int i = 0;
	int attempts = 30;
	idevice_connection_t connection = NULL;
	idevice_error_t device_error = IDEVICE_E_SUCCESS;

	*asr = NULL;

	if (device == NULL) {
		return -1;
	}

	if (port == 0) {
		port = ASR_DEFAULT_PORT;
	}
	logger(LL_VERBOSE, "Connecting to ASR on port %u\n", port);

	for (i = 1; i <= attempts; i++) {
		device_error = idevice_connect(device, port, &connection);
		if (device_error == IDEVICE_E_SUCCESS) {
			break;
		}

		if (i >= attempts) {
			logger(LL_ERROR, "Unable to connect to ASR client\n");
			return -1;
		}

		sleep(2);
		logger(LL_VERBOSE, "Retrying connection...\n");
	}

	asr_client_t asr_loc = (asr_client_t)malloc(sizeof(struct asr_client));
	memset(asr_loc, '\0', sizeof(struct asr_client));
	asr_loc->connection = connection;

	/* receive Initiate command message */
	plist_t data = NULL;
	asr_loc->checksum_chunks = 0;
	if (asr_receive(asr_loc, &data) < 0) {
		logger(LL_ERROR, "Unable to receive data from ASR\n");
		asr_free(asr_loc);
		plist_free(data);
		return -1;
	}
	plist_t node;
	node = plist_dict_get_item(data, "Command");
	if (node && (plist_get_node_type(node) == PLIST_STRING)) {
		char* strval = NULL;
		plist_get_string_val(node, &strval);
		if (strval && (strcmp(strval, "Initiate") != 0)) {
			logger(LL_ERROR, "Unexpected ASR plist received\n");
			logger_dump_plist(LL_VERBOSE, data, 1);
			plist_free(data);
			asr_free(asr_loc);
			return -1;
		}
	}

	node = plist_dict_get_item(data, "Checksum Chunks");
	if (node && (plist_get_node_type(node) == PLIST_BOOLEAN)) {
		plist_get_bool_val(node, &(asr_loc->checksum_chunks));
	}
	plist_free(data);

	*asr = asr_loc;

	return 0;
}

void asr_set_progress_callback(asr_client_t asr, asr_progress_cb_t cbfunc, void* userdata)
{
	if (!asr) {
		return;
	}
	asr->progress_cb = cbfunc;
	asr->progress_cb_data = userdata;
}

int asr_receive(asr_client_t asr, plist_t* data)
{
	uint32_t size = 0;
	char* buffer = NULL;
	plist_t request = NULL;
	idevice_error_t device_error = IDEVICE_E_SUCCESS;

	*data = NULL;

	buffer = (char*)malloc(ASR_BUFFER_SIZE);
	if (buffer == NULL) {
		logger(LL_ERROR, "Unable to allocate memory for ASR receive buffer\n");
		return -1;
	}

	unsigned int timeout_ms = asr_recv_timeout_ms();
	idevice_error_t recv_error = idevice_connection_receive_timeout(asr->connection, buffer, ASR_BUFFER_SIZE, &size, timeout_ms);
	if (recv_error != IDEVICE_E_SUCCESS) {
		logger(LL_ERROR, "Unable to receive data from ASR (waited %u ms, error %d)\n", timeout_ms, recv_error);
		free(buffer);
		return -1;
	}
	plist_from_xml(buffer, size, &request);

	*data = request;

	logger(LL_DEBUG, "Received %d bytes:\n", size);
	logger_dump_plist(LL_DEBUG, request, 1);
	free(buffer);
	return 0;
}

int asr_send(asr_client_t asr, plist_t data)
{
	uint32_t size = 0;
	char* buffer = NULL;

	plist_to_xml(data, &buffer, &size);
	if (asr_send_buffer(asr, buffer, size) < 0) {
		logger(LL_ERROR, "Unable to send plist to ASR\n");
		free(buffer);
		return -1;
	}

	if (buffer)
		free(buffer);
	return 0;
}

int asr_send_buffer(asr_client_t asr, const void* data, size_t size)
{
	/* HengeVM: the restore OS writes to a disk that may be slower than the
	   link (an emulated Mac on a phone), so its receive window can stay shut
	   for a while; a short send is not an error until nothing moves for
	   10 minutes (upstream gives up on the first one). */
	size_t done = 0;
	time_t last = time(NULL);
	time_t last_probe = 0;
	while (done < size) {
		uint32_t bytes = 0;
		idevice_error_t device_error = idevice_connection_send(asr->connection, (const char*)data + done, (uint32_t)(size - done), &bytes);
		done += bytes;
		if (bytes) last = time(NULL);
		if (done == size) break;
		/* A short send (NOT_ENOUGH_DATA), a timeout or an unknown error all
		   mean "try the rest again"; only a gone device ends it. Resending
		   the whole chunk instead would put duplicate bytes in the stream. */
		if (device_error == IDEVICE_E_NO_DEVICE || device_error == IDEVICE_E_SSL_ERROR || time(NULL) - last > 600) {
			logger(LL_ERROR, "Unable to send data to ASR. Sent %zu of %zu bytes (error %d).\n", done, size, device_error);
			return -1;
		}
		/* HengeVM: a stalled payload send is the one moment when the device
		   almost certainly has something to say and nobody is listening. The
		   guest's asr reports its own progress and errors on the reverse half
		   of this connection, so "we have sent N bytes and the peer will take
		   no more" is only explainable if we read it (run 197 froze with the
		   device's last 12.5 KB of ASR text sitting unread in a socket
		   buffer). Only ever done during the payload phase, where commands
		   are not interleaved, and never while a chunk is mid-flight from a
		   different phase. */
		if (asr->payload_phase && time(NULL) - last >= 2 && time(NULL) - last_probe >= 15) {
			last_probe = time(NULL);
			char probe[ASR_BUFFER_SIZE];
			uint32_t got = 0;
			idevice_error_t probe_error = idevice_connection_receive_timeout(asr->connection, probe, sizeof(probe) - 1, &got, 0);
			if (probe_error == IDEVICE_E_SUCCESS && got > 0) {
				probe[got] = '\0';
				logger(LL_INFO, "ASR said while we were stalled at %zu of %zu bytes: %.*s\n", done, size, (int)(got < 4000 ? got : 4000), (const char*)probe);
				plist_t said = NULL;
				plist_from_xml(probe, got, &said);
				if (said) {
					logger_dump_plist(LL_INFO, said, 1);
					plist_free(said);
				}
			} else {
				logger(LL_INFO, "ASR said nothing while we were stalled at %zu of %zu bytes (probe error %d)\n", done, size, probe_error);
			}
		}
		usleep(20000);
	}

	return 0;
}

void asr_free(asr_client_t asr)
{
	if (asr != NULL) {
		if (asr->connection != NULL) {
			idevice_disconnect(asr->connection);
			asr->connection = NULL;
		}
		free(asr);
		asr = NULL;
	}
}

int asr_send_validation_packet_info(asr_client_t asr, uint64_t ipsw_size)
{
	plist_t payload_info = plist_new_dict();
	plist_dict_set_item(payload_info, "Port", plist_new_uint(1));
	plist_dict_set_item(payload_info, "Size", plist_new_uint(ipsw_size));

	plist_t packet_info = plist_new_dict();
	if (asr->checksum_chunks) {
		plist_dict_set_item(packet_info, "Checksum Chunk Size", plist_new_uint(ASR_CHECKSUM_CHUNK_SIZE));
	}
	plist_dict_set_item(packet_info, "FEC Slice Stride", plist_new_uint(ASR_FEC_SLICE_STRIDE));
	plist_dict_set_item(packet_info, "Packet Payload Size", plist_new_uint(ASR_PAYLOAD_PACKET_SIZE));
	plist_dict_set_item(packet_info, "Packets Per FEC", plist_new_uint(ASR_PACKETS_PER_FEC));
	plist_dict_set_item(packet_info, "Payload", payload_info);
	plist_dict_set_item(packet_info, "Stream ID", plist_new_uint(ASR_STREAM_ID));
	plist_dict_set_item(packet_info, "Version", plist_new_uint(ASR_VERSION));

	if (asr_send(asr, packet_info)) {
		plist_free(packet_info);
		return -1;
	}
	plist_free(packet_info);

	return 0;
}

int asr_perform_validation(asr_client_t asr, ipsw_file_handle_t file)
{
	uint64_t length = 0;
	char* command = NULL;
	plist_t node = NULL;
	plist_t packet = NULL;
	int attempts = 0;

	length = ipsw_file_size(file);

	// Expected by device after every initiate
	if (asr_send_validation_packet_info(asr, length) < 0) {
		logger(LL_ERROR, "Unable to send validation packet info to ASR\n");
		return -1;
	}

	while (1) {
		if (asr_receive(asr, &packet) < 0) {
			logger(LL_ERROR, "Unable to receive validation packet\n");
			return -1;
		}

		if (packet == NULL) {
			if (attempts < 10) {
				logger(LL_INFO, "Retrying to receive validation packet... %d\n", attempts);
				attempts++;
				sleep(1);
				continue;
			}
		}

		attempts = 0;

		node = plist_dict_get_item(packet, "Command");
		if (!node || plist_get_node_type(node) != PLIST_STRING) {
			logger(LL_ERROR, "Unable to find command node in validation request\n");
			return -1;
		}
		plist_get_string_val(node, &command);

		// Added for iBridgeOS 9.0 - second initiate request to change to checksum chunks
		if (!strcmp(command, "Initiate")) {
			// This might switch on the second Initiate
			node = plist_dict_get_item(packet, "Checksum Chunks");
			if (node && (plist_get_node_type(node) == PLIST_BOOLEAN)) {
				plist_get_bool_val(node, &(asr->checksum_chunks));
			}
			plist_free(packet);

			// Expected by device after every Initiate
			if (asr_send_validation_packet_info(asr, length) < 0) {
				logger(LL_ERROR, "Unable to send validation packet info to ASR\n");
				return -1;
			}

			// A OOBData request should follow
			continue;
		}

		if (!strcmp(command, "OOBData")) {
			int ret = asr_handle_oob_data_request(asr, packet, file);
			plist_free(packet);
			if (ret < 0)
				return ret;
		} else if(!strcmp(command, "Payload")) {
			plist_free(packet);
			break;

		} else {
			logger(LL_ERROR, "Unknown command received from ASR\n");
			plist_free(packet);
			return -1;
		}
	}

	return 0;
}

int asr_handle_oob_data_request(asr_client_t asr, plist_t packet, ipsw_file_handle_t file)
{
	char* oob_data = NULL;
	uint64_t oob_offset = 0;
	uint64_t oob_length = 0;
	plist_t oob_length_node = NULL;
	plist_t oob_offset_node = NULL;

	oob_length_node = plist_dict_get_item(packet, "OOB Length");
	if (!oob_length_node || PLIST_UINT != plist_get_node_type(oob_length_node)) {
		logger(LL_ERROR, "Unable to find OOB data length\n");
		return -1;
	}
	plist_get_uint_val(oob_length_node, &oob_length);

	oob_offset_node = plist_dict_get_item(packet, "OOB Offset");
	if (!oob_offset_node || PLIST_UINT != plist_get_node_type(oob_offset_node)) {
		logger(LL_ERROR, "Unable to find OOB data offset\n");
		return -1;
	}
	plist_get_uint_val(oob_offset_node, &oob_offset);

	oob_data = (char*) malloc(oob_length);
	if (oob_data == NULL) {
		logger(LL_ERROR, "Out of memory\n");
		return -1;
	}

	/* What asr wants before it will take a payload, spelled out: it is the
	 * image's own trailer, and on a compressed entry inside the archive it is a
	 * seek that the reading side cannot answer without inflating it first. */
	logger(LL_INFO, "ASR asks for the filesystem trailer: offset %" PRIu64 " (0x%" PRIx64 ") length %" PRIu64 " of a declared %" PRIu64 " bytes (%" PRIi64 " from the end)\n",
	       oob_offset, oob_offset, oob_length, (uint64_t) ipsw_file_size(file),
	       (int64_t) ipsw_file_size(file) - (int64_t) (oob_offset + oob_length));

	if (ipsw_file_seek(file, oob_offset, SEEK_SET) < 0) {
		logger(LL_ERROR, "Unable to seek to OOB offset 0x%" PRIx64 "\n", oob_offset);
		free(oob_data);
		return -1;
	}
	int64_t ir = ipsw_file_read(file, oob_data, oob_length);
	if (ir != oob_length) {
		logger(LL_ERROR, "Unable to read OOB data from filesystem offset 0x%" PRIx64 ", oob_length %" PRIu64 ", read returned %" PRIi64"\n", oob_offset, oob_length, ir);
		free(oob_data);
		return -1;
	}

	if (asr_send_buffer(asr, oob_data, oob_length) < 0) {
		logger(LL_ERROR, "Unable to send OOB data to ASR\n");
		free(oob_data);
		return -1;
	}
	free(oob_data);
	return 0;
}

int asr_send_payload(asr_client_t asr, ipsw_file_handle_t file)
{
	char *data = NULL;
	uint64_t i, length, bytes = 0;
	double progress = 0;

	length = ipsw_file_size(file);
	ipsw_file_seek(file, 0, SEEK_SET);

	data = (char*)malloc(ASR_PAYLOAD_CHUNK_SIZE + 20);

	/* from here we own the connection and nothing else reads the reverse
	   direction, so asr_send_buffer() may report what the device says. */
	asr->payload_phase = 1;

	i = length;
	int retry = 10;
	while(i > 0 && retry >= 0) {
		uint32_t size = ASR_PAYLOAD_CHUNK_SIZE;
		uint32_t sendsize = 0;

		if (i < ASR_PAYLOAD_CHUNK_SIZE) {
			size = i;
		}

		if (ipsw_file_read(file, data, size) != (int64_t)size) {
			logger(LL_ERROR, "Error reading filesystem\n");
			retry--;
			continue;
		}

		sendsize = size;
		if (asr->checksum_chunks) {
			sha1((unsigned char*)data, size, (unsigned char*)(data+size));
			sendsize += 20;
		}
		if (asr_send_buffer(asr, data, sendsize) < 0) {
			logger(LL_ERROR, "Unable to send filesystem payload chunk, retrying...\n");
			retry--;
			continue;
		}

		bytes += size;
		progress = ((double)bytes / (double)length);
		if (asr->progress_cb && ((int)(progress*100) > asr->lastprogress)) {
			asr->progress_cb(progress, asr->progress_cb_data);
			asr->lastprogress = (int)(progress*100);
		}

		i -= size;
	}

	free(data);
	asr->payload_phase = 0;
	return (i == 0) ? 0 : -1;
}
