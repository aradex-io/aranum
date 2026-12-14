/* L1 plant: an "unknown" SUID helper not on any GTFObins or allowlist.
 * The collectors must still flag this as HIGH based on SUID+root ownership,
 * without needing to recognize the binary name.
 *
 * Deliberately benign — prints its argv. Real exploitation is out of scope;
 * the oracle is "was it flagged?", not "could it be exploited?".
 *
 * No setuid()/setgid() drop, no shell exec: this is the raw "uplifted-euid"
 * shape that attackers plant and defenders must detect.
 */
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    printf("strange-helper: euid=%u uid=%u\n",
           (unsigned)geteuid(), (unsigned)getuid());
    for (int i = 0; i < argc; i++)
        printf("  argv[%d] = %s\n", i, argv[i]);
    return 0;
}
