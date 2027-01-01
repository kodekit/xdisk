#pragma once
/// Opens a disk device read-only. Falls back to Apple's authopen, which asks the
/// user for permission and hands back a descriptor, so xdisk itself never runs as root.
/// Returns a descriptor, or -errno (-ECANCELED when the user declines).
int xd_open_readonly(const char *path);
/// A socket to use as a child's standard input, holding copies of the descriptors for
/// it to pick up. Returns the socket, or -errno.
int xd_hand_over(const int *fds, int count);
