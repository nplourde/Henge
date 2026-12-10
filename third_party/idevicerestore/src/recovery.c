/*
 * recovery.c
 * Functions for handling idevices in recovery mode
 *
 * Copyright (c) 2012-2019 Nikias Bassen. All Rights Reserved.
 * Copyright (c) 2010-2012 Martin Szulecki. All Rights Reserved.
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libirecovery.h>
#include <libimobiledevice/restore.h>
#include <libimobiledevice/libimobiledevice.h>

#include <libtatsu/tss.h>

#include "idevicerestore.h"
#include "img3.h"
#include "restore.h"
#include "recovery.h"

static int recovery_progress_callback(irecv_client_t client, const irecv_event_t* event)
{
	if (event->type == IRECV_PROGRESS) {
		set_progress('RECV', (double)(event->progress/100.0));
	}
	return 0;
}

void recovery_client_free(struct idevicerestore_client_t* client)
{
	if (client) {
		finalize_progress('RECV');
		if (client->recovery) {
			if(client->recovery->client) {
				irecv_close(client->recovery->client);
				client->recovery->client = NULL;
			}
			free(client->recovery);
			client->recovery = NULL;
		}
	}
}

int recovery_client_new(struct idevicerestore_client_t* client)
{
	int i = 0;
	int attempts = 20;
	irecv_client_t recovery = NULL;
	irecv_error_t recovery_error = IRECV_E_UNKNOWN_ERROR;

	if(client->recovery == NULL) {
		client->recovery = (struct recovery_client_t*)malloc(sizeof(struct recovery_client_t));
		if (client->recovery == NULL) {
			logger(LL_ERROR, "Out of memory\n");
			return -1;
		}
		memset(client->recovery, 0, sizeof(struct recovery_client_t));
	}

	for (i = 1; i <= attempts; i++) {
		recovery_error = irecv_open_with_ecid(&recovery, client->ecid);
		if (recovery_error == IRECV_E_SUCCESS) {
			break;
		}

		if (i >= attempts) {
			logger(LL_ERROR, "Unable to connect to device in recovery mode\n");
			return -1;
		}

		sleep(4);
		logger(LL_DEBUG, "Retrying connection...\n");
	}

	if (client->srnm == NULL) {
		const struct irecv_device_info *device_info = irecv_get_device_info(recovery);
		if (device_info && device_info->srnm) {
			client->srnm = strdup(device_info->srnm);
			logger(LL_INFO, "INFO: device serial number is %s\n", client->srnm);
		}
	}

	irecv_event_subscribe(recovery, IRECV_PROGRESS, &recovery_progress_callback, NULL);
	client->recovery->client = recovery;
	return 0;
}

int recovery_set_autoboot(struct idevicerestore_client_t* client, int enable)
{
	irecv_error_t recovery_error = IRECV_E_SUCCESS;

	recovery_error = irecv_send_command(client->recovery->client, (enable) ? "setenv auto-boot true" : "setenv auto-boot false");
	if (recovery_error != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to set auto-boot environmental variable\n");
		return -1;
	}

	recovery_error = irecv_send_command(client->recovery->client, "saveenv");
	if (recovery_error != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to save environmental variable\n");
		return -1;
	}

	return 0;
}

int recovery_enter_restore(struct idevicerestore_client_t* client, plist_t build_identity)
{
    if (client->macos_variant) {
        client->restore_boot_args = strdup("rd=md0 nand-enable-reformat=1 -progress -restore");
    } else if (client->build_major >= 8) {
        client->restore_boot_args = strdup("rd=md0 nand-enable-reformat=1 -progress");
    }

	/* upload data to make device boot restore mode */

	if(client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return -1;
		}
	}

	if ((client->build_major > 8) && !(client->flags & FLAG_CUSTOM)) {
		if (!client->image4supported) {
			/* send ApTicket */
			if (recovery_send_ticket(client) < 0) {
				logger(LL_ERROR, "Unable to send APTicket\n");
				return -1;
			}
		}
	}

	logger(LL_INFO, "Recovery Mode Environment:\n");
	char* value = NULL;
	irecv_getenv(client->recovery->client, "build-version", &value);
	logger(LL_INFO, "iBoot build-version=%s\n", (value) ? value : "(unknown)");
	free(value);
	value = NULL;

	irecv_getenv(client->recovery->client, "build-style", &value);
	logger(LL_INFO, "iBoot build-style=%s\n", (value) ? value : "(unknown)");
	free(value);
	value = NULL;

	unsigned long boot_stage = 0;
	irecv_getenv(client->recovery->client, "boot-stage", &value);
	if (value) {
		boot_stage = strtoul(value, NULL, 0);
	}
	if (boot_stage > 0) {
		logger(LL_INFO, "iBoot boot-stage=%s\n", value);
		free(value);
		value = NULL;
		if (boot_stage != 2) {
			logger(LL_ERROR, "iBoot should be at boot stage 2, continuing anyway...\n");
		}
	}

	unsigned long radio_error = 0;
	/* HengeVM: a virtual Mac has no radio, and macOS 27's iBEC (mBoot) panics answering a getenv of a
	   variable it does not have (its cmd-results message overflows), so radio-error is not asked. */
	value = NULL;
	if (getenv("HV_ASK_RADIO_ERROR"))
		irecv_getenv(client->recovery->client, "radio-error", &value);
	if (value) {
		radio_error = strtoul(value, NULL, 0);
	}
	if (radio_error > 0) {
		logger(LL_INFO, "radio-error=%s\n", value);
		free(value);
		value = NULL;
		irecv_getenv(client->recovery->client, "radio-error-string", &value);
		if (value) {
			logger(LL_INFO, "radio-error-string=%s\n", value);
			free(value);
			value = NULL;
		}
	}

	if (recovery_set_autoboot(client, 0) < 0) {
		return -1;
	}

	/* send logo and show it */
	if (recovery_send_applelogo(client, build_identity) < 0) {
		logger(LL_ERROR, "Unable to send AppleLogo\n");
		return -1;
	}

	/* send components loaded by iBoot */
	if (recovery_send_loaded_by_iboot(client, build_identity) < 0) {
		logger(LL_ERROR, "Unable to send components supposed to be loaded by iBoot\n");
		return -1;
	}

	/* send ramdisk and run it */
	if (recovery_send_ramdisk(client, build_identity) < 0) {
		logger(LL_ERROR, "Unable to send Ramdisk\n");
		return -1;
	}

	/* send devicetree and load it */
	if (recovery_send_component_and_command(client, build_identity, "RestoreDeviceTree", "devicetree") < 0) {
		logger(LL_ERROR, "Unable to send DeviceTree\n");
		return -1;
	}

	if (build_identity_has_component(build_identity, "RestoreSEP")) {
		/* send rsepfirmware and load it */
		if (recovery_send_component_and_command(client, build_identity, "RestoreSEP", "rsepfirmware") < 0) {
			logger(LL_ERROR, "Unable to send RestoreSEP\n");
			return -1;
		}
	}

	mutex_lock(&client->device_event_mutex);
	if (recovery_send_kernelcache(client, build_identity) < 0) {
		mutex_unlock(&client->device_event_mutex);
		logger(LL_ERROR, "Unable to send KernelCache\n");
		return -1;
	}

	logger(LL_DEBUG, "Waiting for device to disconnect...\n");
	/* MBOOT_RECOVERY_PATIENCE_MS. The 30 s here is a fixed wall-clock wait for the
	 * ramdisk's USB driver to bring the guest back onto the bus. This guest does that
	 * 31-39 s after the kernelcache is loaded, under TCG on x86-64, so the deadline
	 * lands inside the guest's own startup time and the run ends "Failed to place
	 * device in restore mode" although the guest was on its way - it took the bus
	 * 1.3 s after giving up in one such run. The default stays upstream's. */
	int patience_ms = 30000;
	if (getenv("MBOOT_RECOVERY_PATIENCE_MS")) {
		patience_ms = atoi(getenv("MBOOT_RECOVERY_PATIENCE_MS"));
		logger(LL_INFO, "Waiting up to %d ms for the device to reappear\n", patience_ms);
	}
	cond_wait_timeout(&client->device_event_cond, &client->device_event_mutex, patience_ms);
	if (client->mode == MODE_RECOVERY || (client->flags & FLAG_QUIT)) {
		mutex_unlock(&client->device_event_mutex);
		logger(LL_ERROR, "Failed to place device in restore mode\n");
		return -1;
	}
	mutex_unlock(&client->device_event_mutex);

	return 0;
}

int recovery_send_ticket(struct idevicerestore_client_t* client)
{
	if (!client->tss) {
		logger(LL_ERROR, "ApTicket requested but no TSS present\n");
		return -1;
	}

	unsigned char* data = NULL;
	uint32_t size = 0;
	if (tss_response_get_ap_ticket(client->tss, &data, &size) < 0) {
		logger(LL_ERROR, "Unable to get ApTicket from TSS request\n");
		return -1;
	}

	logger(LL_INFO, "Sending APTicket (%d bytes)\n", size);
	irecv_error_t err = irecv_send_buffer(client->recovery->client, data, size, 0);
	free(data);
	if (err != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to send APTicket: %s\n", irecv_strerror(err));
		return -1;
	}

	err = irecv_send_command(client->recovery->client, "ticket");
	if (err != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to send ticket command\n");
		return -1;
	}

	return 0;
}

/* mBoot: give the tree the guest is about to be handed an NVRAM store.
 *
 * A real Apple-silicon Mac's device tree carries the NVRAM store itself as a
 * property of /chosen, because iBoot is what owns the store. The tree this
 * restore uploads does not: the copy that landed in the guest's RAM at
 * 0x8ec00000 in run 115 has nvram-bank-size 0x80000, nvram-bank-count 2 and
 * nvram-current-bank 1 on the node whose AAPL,phandle is 4 - chosen, holding
 * boot-nonce, random-seed, boot-manifest-hash, secure-boot and
 * firmware-version - and no store property at any offset. The kernel says so in
 * words readable in its own code: the length of that property is loaded at
 * 0xfffffe00083bf04c, `cbz w22` at 0xfffffe00083bf050 branches to the block
 * that logs "NVRAM size is 0 bytes, possibly due to bad config with iBoot + xnu
 * mismatch", no store means no handler, no handler means no IONVRAM service,
 * and every attempt that has ever reached the restore stage ends in ramrod
 * waiting on a service that never appears.
 *
 * Editing the tree inside the guest's RAM was tried through five runs and each
 * time it either landed in a copy nothing reads (there are two, and the one
 * with a store is iBoot's own) or corrupted the copy iBoot is live on, after
 * which the ramdisk never comes back onto the USB bus at all. Editing the
 * payload here means iBoot installs a tree that already carries a store, the
 * boot arguments' deviceTreeLength is right because the payload always was, and
 * the emulator stops touching guest memory during the guest's boot.
 *
 * The property is not inserted. Insertion moves the rest of the tree and
 * changes a length the guest has already been told about; instead a property
 * the tree already carries, with a value at least as large as a V3 header, is
 * renamed in place and its value rewritten, which moves nothing. Which property
 * is a knob because every candidate means something: in run 115's copy
 * cl4-entropy is 128 zero bytes, osenvironment says "upgrade" and means
 * something to the installer, boot-manifest-hash and firmware-version mean
 * something to the restore.
 *
 * The header comes from the parser at 0xfffffe00083c2830: it loads a plain
 * little-endian u32 at +0x00 and compares it with 0x4e565633 (so the bytes in
 * memory are 33 56 56 4e, "NVV3"), requires the byte at +0x0e to be 1, requires
 * the word at +0x04 to equal the length of the property it was handed, then
 * copies +0x08, +0x10 and (+0x14 - 0x18) into the handler at +0x2c, +0x44 and
 * +0x40. Deriving every size from the property's own length is what makes that
 * check and the caller's at 0xfffffe00083bf414 - the handler's +0x08 against
 * the same length - agree without guessing at what the fields mean.
 */
static void dt_put_u32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v);
	p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16);
	p[3] = (unsigned char)(v >> 24);
}

static uint32_t dt_get_u32(const unsigned char *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
		((uint32_t)p[3] << 24);
}

static void dt_graft_nvram_store(void *data, size_t size, const char *component)
{
	const char *give = getenv("MBOOT_DT_NVRAM");
	static const char raw[32] = "nvram-raw";
	unsigned char needle[32] = { 0 };
	unsigned char *base = (unsigned char *)data, *hit = NULL;
	size_t i;

	if (!give || !*give || strlen(give) >= sizeof needle) {
		return;
	}
	memcpy(needle, give, strlen(give));
	/* The tree begins somewhere inside the IM4P and the alignment of the
	 * records inside it is relative to that beginning, so step four bytes
	 * from the start of the payload and let the length field say whether
	 * this is the record. */
	for (i = 0; i + 36 <= size; i += 4) {
		uint32_t len = dt_get_u32(base + i + 32);

		if (memcmp(base + i, needle, sizeof needle) != 0) {
			continue;
		}
		if ((len & 0x80000000u)) {
			len &= 0x7fffffffu;    /* a syscfg reference, still a length */
		}
		if (len < 0x20 || i + 36 + (size_t)len > size) {
			continue;
		}
		hit = base + i;
		break;
	}
	if (!hit) {
		logger(LL_INFO, "mBoot: no %s property record in the %zu byte %s payload, so no store was grafted onto it\n", give, size, component);
		return;
	}
	{
		uint32_t len = dt_get_u32(hit + 32) & 0x7fffffffu;
		unsigned char *store = hit + 36;

		memset(store, 0, len);
		dt_put_u32(store + 0x00, 0x4e565633u);
		dt_put_u32(store + 0x04, len);
		dt_put_u32(store + 0x08, len);
		dt_put_u32(store + 0x0c, 0x00010000u);   /* the 1 the parser wants at +0x0e */
		dt_put_u32(store + 0x14, len);
		memset(hit, 0, sizeof needle);
		memcpy(hit, raw, sizeof needle);
		logger(LL_INFO, "mBoot: %s's %s record at +0x%zx became a %u byte nvram-raw store: V3 magic, and the size at +0x04 set to the property's own length because the parser at 0xfffffe00083c2830 compares those two\n", component, give, hit - base, len);
	}
}

/*
 * mBoot 38.27: turn a SysCfg reference the guest cannot resolve into a literal.
 *
 * The 27.2.1 device tree carries gpu-sysmem-reserve-percent with the value "syscfg/gsrp". The high bit
 * of that record's length field is not a string marker. 38.27 counted it on this tree: 0x80000000 sits
 * on the length field of all 25 properties whose values read "syscfg/..." and on none of the literals,
 * whose length fields are plain (model "VirtualMac2,1", time-stamp, target-type, role, compatible, reg).
 * This fork already says what the bit means, four functions above, where a length is masked with the
 * comment "a syscfg reference, still a length". A reference names a key in a store this machine has
 * never supplied: 38.26 found no SysCfg component in any IPSW we hold and no syscfg channel in henge,
 * and 18 of the 25 references are absent from the tree the running guest holds in RAM, which is what an
 * unresolvable reference becomes - the property is dropped, not defaulted to zero.
 *
 * This one is worth resolving because of where it sits. The property exists only in the generation
 * whose GPU driver never maps its registers (38.24: iBootStage2's own display driver walks the whole
 * six-rung ladder against this very device, and afterwards XNU issues no accesses at all), and 38.26
 * read the record at offset 42,236 of the decoded tree, in the gfx node, beside the reg and interrupts
 * the driver is known to read.
 *
 * The edit cannot be made on the volume afterwards. Run 465 edited the tree there and iBootStage2
 * answered with recovery mode; run 466 edited it correctly - headers verified intact, an OCTET STRING
 * declaring exactly the payload written, one record changed, no length anywhere moved - and produced a
 * serial byte-identical to run 465's (sha256 8159091d...), while run 464 with Apple's bytes booted the
 * volume. Whatever records what the component is was recorded at restore time, so the change has to
 * happen here, before the guest is told what the component is. That is the same reason the nvram-raw
 * graft above has worked since the runs numbered in the 100s: a tree edited on this path installs, a
 * tree edited afterwards does not install at all.
 *
 * Like that graft, nothing moves. The record keeps the value budget it already had: the reference bit
 * comes off the length field and the literal goes into the budget, so every later record stays at its
 * stride and the boot arguments' deviceTreeLength stays right.
 */
/* One counter for the whole restore, because the restore sends the tree twice. Run 461's log shows
 * RestoreDeviceTree sent to the ramdisk at 19:55:14 and DeviceTree sent to the installed machine at
 * 20:39:18, and only the installed one carries gpu-sysmem-reserve-percent. So "this component has no
 * such record" is the expected shape of half the sends and cannot be an error on its own. What would be
 * an error is a restore in which no component ever did, and that is what dt_graft_gsrp_check reports,
 * from idevicerestore.c after restore_device returns: a run whose graft silently failed would spend an
 * hour booting and then answer a GPU question about a tree that was never changed. */

/* Correction, from run 467, and it invalidates the paragraph above.
 *
 * The installed DeviceTree is not sent through this file at all. That send is restore.c's
 * "About to send %s" path - restore.c:4689 and restore.c:4818 - and neither calls
 * dt_graft_syscfg_literal, so a graft placed here can only ever reach components that go through
 * recovery_send_component: the ramdisk's tree, the restore's kernelcache, and the rest of the
 * boot-time set. Run 467's log is what shows this, and it shows it exactly: one instrument line at
 * 07:41:07 about the 12,229-byte RestoreDeviceTree payload, which is this function reporting the
 * expected absence of the record, and silence at 08:24:19 when DeviceTree itself went, which is a
 * sender that never asks. dt_graft_gsrp_check then reports zero for the whole restore, which is the
 * right verdict about a mechanism that was never in the path.
 *
 * Two more facts about this file, measured rather than assumed. idevicerestore contains no LZFSE
 * anywhere in its source, so the component bytes it holds are compressed and a scan for a 32-byte
 * padded property name in them cannot find the record even in a send that does come through here.
 * And the components Apple personalizes are re-wrapped by the TSS flow, so a payload edited after
 * personalization would not match its ticket.
 *
 * The disk route is closed too, by two runs rather than by reasoning: run 465 patched four copies of
 * the tree inside the volume at remembered offsets and iBootStage2 answered with recovery mode, and
 * run 466 patched four copies at derived offsets - framing validated by walking back to the IM4P
 * header, reference bit cleared, value budget respected, no record moved - and produced serial
 * byte-identical to run 465. It is the APFS System volume seal re-verifying, and it does not care
 * which bytes changed.
 *
 * What is left is the copy in the guest's RAM, and hw/vmapple/vmapple.c already reaches those: the
 * NCM property rename, the configuration-string rewrite, and the nvram-bank fix, which is what took
 * runs 109-126 out of ramrod_wait_for_nvram and let the restore continue. That last one is the
 * evidence that a record rewritten in RAM is a record the kernel reads. The gpu-sysmem-reserve-percent
 * pass added there is asked for by MBOOT_ADT_GSRP=<literal>; it clears the reference bit, keeps the
 * value area at its 12 bytes so no record behind it moves, and changes nothing when the variable is
 * unset. Run 468 is the first boot to ask for it. */
static int gsrp_records_grafted = 0;
static int gsrp_budget_violation = 0;

int dt_graft_gsrp_check(void)
{
	const char *give = getenv("MBOOT_DT_GSRP");

	if (!give || !*give) {
		return 0;					/* not asked for: nothing can have gone wrong */
	}
	if (gsrp_budget_violation) {
		logger(LL_ERROR, "mBoot: MBOOT_DT_GSRP=%s does not fit the value budget the property record "
		       "already has, so nothing was written and the installed tree still holds the SysCfg "
		       "reference.\n", give);
		return -1;
	}
	if (gsrp_records_grafted == 0) {
		logger(LL_ERROR, "mBoot: the restore finished and no DeviceTree component it sent carried a "
		       "gpu-sysmem-reserve-percent record, though MBOOT_DT_GSRP=%s was asked for. Every GPU "
		       "register question this machine will now answer is a question about a tree that was "
		       "never changed.\n", give);
		return -1;
	}
	logger(LL_INFO, "mBoot: MBOOT_DT_GSRP=%s was applied to %d record(s): the installed device tree now "
	       "holds a literal where the guest would otherwise have asked a SysCfg store that this machine "
	       "has never supplied, and 18 such unanswered references are dropped from the tree rather than "
	       "defaulted\n", give, gsrp_records_grafted);
	return 0;
}

static int dt_graft_syscfg_literal(void *data, size_t size, const char *component)
{
	const char *give = getenv("MBOOT_DT_GSRP");	/* the literal to write, e.g. "16" */
	static const char prop[32] = "gpu-sysmem-reserve-percent";
	unsigned char *base = (unsigned char *)data;
	size_t i;
	int hits = 0;

	if (!give || !*give) {
		return 0;					/* not asked for: not this kind of run */
	}
	for (i = 0; i + 36 <= size; i += 4) {
		uint32_t before, len;
		if (memcmp(base + i, prop, sizeof prop) != 0) {
			continue;
		}
		before = dt_get_u32(base + i + 32);
		if (!(before & 0x80000000u)) {
			logger(LL_INFO, "mBoot: %s already carries gpu-sysmem-reserve-percent as a literal at "
			       "+0x%zx (length field 0x%08x), so there is no reference to resolve and nothing to "
			       "graft\n", component, i, before);
			hits++;
			continue;
		}
		len = before & 0x0fffffffu;
		if (len < 0x20 || i + 36 + len > size) {
			continue;
		}
		if (strlen(give) + 1 > len) {
			logger(LL_ERROR, "mBoot: gpu-sysmem-reserve-percent's value budget in %s is %u bytes and "
			       "\"%s\" plus its NUL needs %zu. That budget is what the offset of every record behind "
			       "it is computed from, so the replacement has to fit rather than the tree move.\n",
			       component, len, give, strlen(give) + 1);
			gsrp_budget_violation = 1;
			return -1;
		}
		memset(base + i + 36, 0, len);
		memcpy(base + i + 36, give, strlen(give));
		dt_put_u32(base + i + 32, len);		/* the reference bit is what comes off */
		logger(LL_INFO, "mBoot: %s's gpu-sysmem-reserve-percent record at +0x%zx now reads \"%s\" as a "
		       "literal: the length field went 0x%08x -> 0x%08x and the value budget stayed %u bytes, so "
		       "no record behind it moved. The guest had been reading \"syscfg/gsrp\" and asking a store "
		       "this machine never answers, which is how the property vanished from its own tree\n",
		       component, i, give, before, len, len);
		hits++;
	}
	if (!hits) {
		logger(LL_INFO, "mBoot: the %zu byte %s payload carries no gpu-sysmem-reserve-percent record, "
		       "which is the expected shape for the ramdisk's tree; run 461 sent RestoreDeviceTree at "
		       "19:55 and DeviceTree at 20:39. This is not a pass: the restore as a whole is checked by "
		       "dt_graft_gsrp_check\n", size, component);
		return 0;
	}
	gsrp_records_grafted += hits;
	return 0;
}

/* Finding 67.5's byte controls need two things the normal path cannot give: a copy of the
 * exact bytes that go on the wire, and the ability to put different bytes there. Both names
 * are scoped to one component - MBOOT_SEND_COMPONENT, default "iBEC" - because aiming an
 * override at the iBEC must not quietly change what the iBSS send puts on the bus: the
 * control would then be answering a question nobody asked.
 *
 *   MBOOT_SEND_DUMP=<file>   write what would be sent, then send it unchanged
 *   MBOOT_SEND_FILE=<file>   send this file instead of that
 *
 * It lives here rather than in one sender because the same bytes leave this machine by two
 * routes and only one of them was obvious: dfu_send_component (dfu.c) is what a guest in DFU
 * mode is served - which is every attempt this repository has ever made against macOS
 * 27.2.1, "Unable to place device into recovery mode from DFU mode" says so - and
 * recovery_send_component (below) is what a guest already in recovery mode is served. The
 * first controlled send of 67.5 went into recovery.c, printed nothing, and changed nothing,
 * which is the measurement that found the second route.
 *
 * Reported at LL_ERROR, not LL_DEBUG, because 67.4 is the record of what a fact printed at
 * debug level costs: an exchange that refused and said so through debug() printed nothing at
 * the default level, and that wall took a day longer than it needed to.
 *
 * Returns 0 to go on sending *datap/*sizep (possibly replaced) and -1 to refuse the send: a
 * control that silently sent the ticketed image anyway would be worse than no control. */
int mboot_send_override(const char* component, void** datap, size_t* sizep)
{
	void* data = *datap;
	size_t size = *sizep;
	const char* which = getenv("MBOOT_SEND_COMPONENT");
	const char* want = (which && *which) ? which : "iBEC";
	if (strcmp(component, want) != 0) {
		return 0;
	}
	const char* dump = getenv("MBOOT_SEND_DUMP");
	const char* repl = getenv("MBOOT_SEND_FILE");
	if (dump && *dump) {
		FILE* f = fopen(dump, "wb");
		int ok = f && (fwrite(data, 1, size, f) == size);
		if (ok) {
			fclose(f);
			logger(LL_ERROR, "sent-bytes: %s as it would go, %zu bytes, written to %s\n",
				      component, size, dump);
		} else {
			if (f) fclose(f);
			logger(LL_ERROR, "sent-bytes: MBOOT_SEND_DUMP could not write %s. The bytes that\n"
				      "would have been sent are therefore not on disk, so this run is not the\n"
				      "control it was started as; refusing to continue.\n", dump);
			return -1;
		}
	}
	if (repl && *repl) {
		FILE* f = fopen(repl, "rb");
		long n = (f && fseek(f, 0, SEEK_END) == 0) ? ftell(f) : -1;
		void* alt = (n > 0) ? malloc((size_t)n) : NULL;
		if (!f || n < 0 || !alt || (fseek(f, 0, SEEK_SET) != 0)
		    || (fread(alt, 1, (size_t)n, f) != (size_t)n)) {
			if (f) fclose(f);
			free(alt);
			logger(LL_ERROR, "sent-bytes: MBOOT_SEND_FILE could not read %s in full. Refusing\n"
				      "to send the ticketed image when this run asked to send that file instead.\n",
				      repl);
			return -1;
		}
		fclose(f);
		/* The comparison is the instrumentation control: a file copied out of a
		 * MBOOT_SEND_DUMP of the same image and identity must produce the identical
		 * verdict, or the override path itself is what changed the outcome. */
		logger(LL_ERROR, "sent-bytes: %s replaced by %s: %ld bytes instead of %zu - %s\n",
			      component, repl, n, size,
			      (n == (long)size && memcmp(alt, data, (size_t)n) == 0)
			      ? "byte-for-byte what would have gone anyway, so this run only tests the hook"
			      : "DIFFERENT BYTES, this is the control");
		free(data);
		*datap = alt;
		*sizep = (size_t)n;
	}
	return 0;
}

int recovery_send_component(struct idevicerestore_client_t* client, plist_t build_identity, const char* component)
{
	size_t size = 0;
	void* data = NULL;
	char* path = NULL;
	irecv_error_t err = 0;

	if (client->tss) {
		if (tss_response_get_path_by_entry(client->tss, component, &path) < 0) {
			logger(LL_DEBUG, "No path for component %s in TSS, will fetch from build_identity\n", component);
		}
	}
	if (!path) {
		if (build_identity_get_component_path(build_identity, component, &path) < 0) {
			logger(LL_ERROR, "Unable to get path for component '%s'\n", component);
			free(path);
			return -1;
		}
	}

	void* component_data = NULL;
	size_t component_size = 0;
	int ret = extract_component(client->ipsw, path, &component_data, &component_size);
	free(path);
	if (ret < 0) {
		logger(LL_ERROR, "Unable to extract component: %s\n", component);
		return -1;
	}

	ret = personalize_component(client, component, component_data, component_size, client->tss, &data, &size);
	free(component_data);
	if (ret < 0) {
		logger(LL_ERROR, "Unable to get personalized component: %s\n", component);
		return -1;
	}

	if (strstr(component, "DeviceTree")) {
		dt_graft_nvram_store(data, size, component);
		(void) dt_graft_syscfg_literal(data, size, component);
	}

	if (mboot_send_override(component, &data, &size) < 0) {
		free(data);
		return -1;
	}

	logger(LL_INFO, "Sending %s (%zu bytes)...\n", component, size);

	// FIXME: Did I do this right????
	register_progress('RECV', "Uploading");
	err = irecv_send_buffer(client->recovery->client, data, size, 0);
	free(data);
	finalize_progress('RECV');
	if (err != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to send %s component: %s\n", component, irecv_strerror(err));
		return -1;
	}

	return 0;
}

int recovery_send_component_and_command(struct idevicerestore_client_t* client, plist_t build_identity, const char* component, const char* command)
{
	irecv_error_t recovery_error = IRECV_E_SUCCESS;

	if (recovery_send_component(client, build_identity, component) < 0) {
		logger(LL_ERROR, "Unable to send %s to device.\n", component);
		return -1;
	}

	recovery_error = irecv_send_command(client->recovery->client, command);
	if (recovery_error != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to execute %s\n", component);
		return -1;
	}

	return 0;
}

int recovery_send_ibec(struct idevicerestore_client_t* client, plist_t build_identity)
{
	const char* component = "iBEC";
	irecv_error_t recovery_error = IRECV_E_SUCCESS;

	if (client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return -1;
		}
	}

	if (recovery_send_component(client, build_identity, component) < 0) {
		logger(LL_ERROR, "Unable to send %s to device.\n", component);
		return -1;
	}

	recovery_error = irecv_send_command_breq(client->recovery->client, "go", 1);
	if (recovery_error != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to execute %s\n", component);
		return -1;
	}
	irecv_usb_control_transfer(client->recovery->client, 0x21, 1, 0, 0, 0, 0, 5000);

	return 0;
}

int recovery_send_applelogo(struct idevicerestore_client_t* client, plist_t build_identity)
{
	const char* component = "RestoreLogo";
	irecv_error_t recovery_error = IRECV_E_SUCCESS;

	if (!build_identity_has_component(build_identity, component)) {
		return 0;
	}

	logger(LL_INFO, "Sending %s...\n", component);
	if (client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return -1;
		}
	}

	if (recovery_send_component(client, build_identity, component) < 0) {
		logger(LL_ERROR, "Unable to send %s to device.\n", component);
		return -1;
	}

	recovery_error = irecv_send_command(client->recovery->client, "setpicture 4");
	if (recovery_error != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to set %s\n", component);
		return -1;
	}

	recovery_error = irecv_send_command(client->recovery->client, "bgcolor 0 0 0");
	if (recovery_error != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to display %s\n", component);
		return -1;
	}

	return 0;
}

int recovery_send_loaded_by_iboot(struct idevicerestore_client_t* client, plist_t build_identity)
{
	if (client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return -1;
		}
	}

	plist_t manifest_node = plist_dict_get_item(build_identity, "Manifest");
	if (!manifest_node || plist_get_node_type(manifest_node) != PLIST_DICT) {
		logger(LL_ERROR, "Unable to find manifest node\n");
		return -1;
	}

	plist_dict_iter iter = NULL;
	plist_dict_new_iter(manifest_node, &iter);
	int err = 0;
	while (iter) {
		char *key = NULL;
		plist_t node = NULL;
		plist_dict_next_item(manifest_node, iter, &key, &node);
		if (key == NULL)
			break;

		plist_t iboot_node = plist_access_path(node, 2, "Info", "IsLoadedByiBoot");
		plist_t iboot_stg1_node = plist_access_path(node, 2, "Info", "IsLoadedByiBootStage1");
		uint8_t is_stg1 = 0;
		if (iboot_stg1_node && plist_get_node_type(iboot_stg1_node) == PLIST_BOOLEAN) {
			plist_get_bool_val(iboot_stg1_node, &is_stg1);
		}
		if (iboot_node && plist_get_node_type(iboot_node) == PLIST_BOOLEAN && !is_stg1) {
			uint8_t b = 0;
			plist_get_bool_val(iboot_node, &b);
			if (b) {
				logger(LL_DEBUG, "%s is loaded by iBoot.\n", key);
				if (recovery_send_component_and_command(client, build_identity, key, "firmware") < 0) {
					logger(LL_ERROR, "Unable to send component '%s' to device.\n", key);
					err++;
				}
			}
		}
		free(key);
	}
	free(iter);

	return (err) ? -1 : 0;
}

int recovery_send_ramdisk(struct idevicerestore_client_t* client, plist_t build_identity)
{
	const char *component = "RestoreRamDisk";
	irecv_error_t recovery_error = IRECV_E_SUCCESS;

	if(client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return -1;
		}
	}

	char* value = NULL;
	irecv_getenv(client->recovery->client, "ramdisk-size", &value);
	logger(LL_INFO, "ramdisk-size=%s\n", (value ? value : "(unknown)"));
	free(value);
	value = NULL;

	if (recovery_send_component(client, build_identity, component) < 0) {
		logger(LL_ERROR, "Unable to send %s to device.\n", component);
		return -1;
	}

	irecv_send_command(client->recovery->client, "getenv ramdisk-delay");

	recovery_error = irecv_send_command(client->recovery->client, "ramdisk");
	if (recovery_error != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to execute %s\n", component);
		return -1;
	}

	sleep(2);

	return 0;
}

int recovery_send_kernelcache(struct idevicerestore_client_t* client, plist_t build_identity)
{
	const char* component = "RestoreKernelCache";
	irecv_error_t recovery_error = IRECV_E_SUCCESS;

	if (client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return -1;
		}
	}

	if (recovery_send_component(client, build_identity, component) < 0) {
		logger(LL_ERROR, "Unable to send %s to device.\n", component);
		return -1;
	}

	irecv_usb_control_transfer(client->recovery->client, 0x21, 1, 0, 0, 0, 0, 5000);

	if (client->restore_boot_args) {
		char setba[256];
		strcpy(setba, "setenv boot-args ");
		strcat(setba, client->restore_boot_args);
		recovery_error = irecv_send_command(client->recovery->client, setba);
	}

	recovery_error = irecv_send_command_breq(client->recovery->client, "bootx", 1);
	if (recovery_error != IRECV_E_SUCCESS) {
		logger(LL_ERROR, "Unable to execute %s\n", component);
		return -1;
	}

	return 0;
}

int recovery_is_image4_supported(struct idevicerestore_client_t* client)
{
	if(client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return 0;
		}
	}

	const struct irecv_device_info *device_info = irecv_get_device_info(client->recovery->client);
	if (!device_info) {
		return 0;
	}

	return (device_info->ibfl & IBOOT_FLAG_IMAGE4_AWARE);
}

int recovery_get_ap_nonce(struct idevicerestore_client_t* client, unsigned char** nonce, unsigned int* nonce_size)
{
	if(client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return -1;
		}
	}

	const struct irecv_device_info *device_info = irecv_get_device_info(client->recovery->client);
	if (!device_info) {
		return -1;
	}

	if (device_info->ap_nonce && device_info->ap_nonce_size > 0) {
		*nonce = (unsigned char*)malloc(device_info->ap_nonce_size);
		if (!*nonce) {
			return -1;
		}
		*nonce_size = device_info->ap_nonce_size;
		memcpy(*nonce, device_info->ap_nonce, *nonce_size);
	}

	return 0;
}

int recovery_get_sep_nonce(struct idevicerestore_client_t* client, unsigned char** nonce, unsigned int* nonce_size)
{
	if(client->recovery == NULL) {
		if (recovery_client_new(client) < 0) {
			return -1;
		}
	}

	const struct irecv_device_info *device_info = irecv_get_device_info(client->recovery->client);
	if (!device_info) {
		return -1;
	}

	if (device_info->sep_nonce && device_info->sep_nonce_size > 0) {
		*nonce = (unsigned char*)malloc(device_info->sep_nonce_size);
		if (!*nonce) {
			return -1;
		}
		*nonce_size = device_info->sep_nonce_size;
		memcpy(*nonce, device_info->sep_nonce, *nonce_size);
	}

	return 0;
}

int recovery_send_reset(struct idevicerestore_client_t* client)
{
	irecv_send_command_breq(client->recovery->client, "reset", 1);
	return 0;
}

