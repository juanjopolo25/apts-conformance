Changed

- `scripts/release_rehearsal.sh` prints the last 40 lines of the build, sdist or install log when one of those steps fails, instead of the last 5, so the line that names the cause is on the screen. See #221.
