/*
 * pktdrv.h - Crynwr Packet Driver interface for 32-bit protected-mode DOS
 * (OpenWatcom / DPMI)
 *
 * Part of the ethersrv DOS port (based on ethersrv-linux by Mateusz Viste)
 * Distributed under the terms of the MIT License.
 */

#ifndef PKTDRV_H_SENTINEL
#define PKTDRV_H_SENTINEL

#include <stdint.h>

/* Initialize Crynwr packet driver on interrupt vector `intno` (0 = auto-scan
 * 0x60..0x7F), register EtherType 0xEDF5, and store the NIC MAC address into
 * `mac_out` (6 bytes).
 * Returns the packet driver interrupt vector (0x60..0xFF) on success, or -1 on
 * error. */
int pkt_init(int intno, uint8_t *mac_out);

/* Poll the conventional-memory RX ring buffer for an incoming frame.
 * Copies up to `maxlen` bytes into `buf`.
 * Returns frame length (> 0) if a frame was received, or 0 if ring is empty. */
int pkt_recv(uint8_t *buf, int maxlen);

/* Transmit an Ethernet frame of `len` bytes using the packet driver.
 * Returns 0 on success, non-zero on failure. */
int pkt_send(const uint8_t *buf, int len);

/* Returns cumulative count of packets dropped due to RX ring overflow or
 * oversized frames. */
uint32_t pkt_get_dropped(void);

/* Query FAT32 extended disk free space (INT 21h AX=7303h) using the
 * conventional-memory scratch buffer owned by pktdrv.
 * `root_drive` should be "X:\\".
 * Returns 0 on success, -1 if unsupported or failed. */
int pkt_dos_extfree(const char *root_drive, uint64_t *total_bytes, uint64_t *free_bytes);

/* Release the packet driver handle and free DPMI conventional memory. */
void pkt_shutdown(void);

#endif
