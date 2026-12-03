#ifndef IMORTAL_RECEIVER_NODE_RELAY_H
#define IMORTAL_RECEIVER_NODE_RELAY_H
#include "receiver_control_client.h"
struct imortal_receiver_node_relay_ports {
 imortal_provider_clock clock;
 imortal_receiver_control_peer_current server_current,node_current;
 void *context;
};
/* Dedicated already-guarded native relay. FD3 is the pinned native control
 * server SEQPACKET channel; FD4 is the pinned Node Unix STREAM with SO_PASSCRED
 * and CLOEXEC; exact FD3/4/5/6/null stdio. Profiles/context/ports independently
 * enrolled by the measured host, never learned from Node frames. One attempt
 * per process. Does not start Node, create listeners, read env/files or sign.
 */
int imortal_receiver_node_relay_begin(const struct imortal_receiver_result_channel *,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_claim *,
 const struct imortal_receiver_node_relay_ports *);
/* Fixed 96-byte scoped commands and 1112-byte PUBLIC replies. Actual Node
 * actor credentials checked for every received fragment, rights closed/denied.
 * No pipelining. -1 terminal deny, 0 pending, 1 reply forwarded, 2 retirement
 * ACK forwarded/terminal. At most one data I/O per step, 8192 steps/<15s total.
 * Caller paces polls and MUST use an external watchdog for blocked callbacks.
 * Capability bytes never leave native server. Close ALL borrowed channels on
 * any outcome; unknown retirement must not be treated as confirmed cleanup.
 */
int imortal_receiver_node_relay_step(void);
int imortal_receiver_node_relay_close(void);
#endif
