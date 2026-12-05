/*
 * Minimal libpam harness for testing pam_fross_key.so against a throwaway
 * service. Mirrors what sudo does: pam_start + pam_authenticate.
 *
 *   gcc -O2 -o pamtest pamtest.c -lpam
 *   ./pamtest <service> <user>
 */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int conversation(int n, const struct pam_message **msg,
                        struct pam_response **resp, void *data) {
    (void)data;
    struct pam_response *r = calloc((size_t)n, sizeof(*r));
    if (!r) return PAM_BUF_ERR;
    for (int i = 0; i < n; i++) {
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF ||
            msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
            const char *pw = getenv("PAMTEST_PASSWORD");
            r[i].resp = strdup(pw ? pw : "");
        } else {
            fprintf(stderr, "[pam] %s\n", msg[i]->msg);
        }
    }
    *resp = r;
    return PAM_SUCCESS;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <service> <user>\n", argv[0]);
        return 2;
    }
    struct pam_conv conv = { conversation, NULL };
    pam_handle_t *pamh = NULL;

    int rc = pam_start(argv[1], argv[2], &conv, &pamh);
    if (rc != PAM_SUCCESS) {
        fprintf(stderr, "pam_start: %d\n", rc);
        return 1;
    }
    rc = pam_authenticate(pamh, 0);
    printf("pam_authenticate = %d (%s)\n", rc, pam_strerror(pamh, rc));
    pam_end(pamh, rc);
    return rc == PAM_SUCCESS ? 0 : 1;
}
