#pragma once
/// Opens a disk device read-only. Falls back to Apple's authopen, which asks the
/// user for permission and hands back a descriptor, so xdisk itself never runs as root.
/// Returns a descriptor, or -errno (-ECANCELED when the user declines).
int xd_open_readonly(const char *path);
