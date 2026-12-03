#ifndef IMORTAL_RECEIVER_CGROUP_OBSERVER_H
#define IMORTAL_RECEIVER_CGROUP_OBSERVER_H
#include <stddef.h>
#include <stdint.h>
struct imortal_receiver_cgroup_events {unsigned populated,frozen;};
/* Strict current kernel format. Unknown/duplicate/partial fields deny. Neither
 * parsing nor an empty snapshot proves approved ownership or stable retirement. */
int imortal_receiver_cgroup_events_parse(const void *,size_t,struct imortal_receiver_cgroup_events *);
/* Trusted external guardian ONLY. Preopened read-only CLOEXEC descriptor and
 * independently enrolled nonzero device/inode pin; no paths, opening, writing,
 * shell, migration, killing or enrollment. Requires real cgroup-v2 filesystem.
 * Output is invalid on failure. Success is a POINT-IN-TIME observation, never
 * authority/currentness, no-delegation, group identity or complete retirement.
 * Caller must prevent concurrent FD replacement and authenticate this exact
 * events inode's association with the independently approved target directory.
 * Do not use a local discovered inode as independent enrollment evidence. */
int imortal_receiver_cgroup_events_read(int,uint64_t,uint64_t,struct imortal_receiver_cgroup_events *);
#endif
