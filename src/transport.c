#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * Minimal hardened C transport shim for Tesla CLI (Rattle).
 *
 * Credential storage modes (never embeds secrets or user info in source/binary):
 *   1. Plain JSON token file if `TESLA_TOKEN_FILE` is set (chmod 0600).
 *   2. Systemd TPM2-encrypted credential (default):
 *        - path: `TESLA_CRED_PATH` or `$HOME/.config/blue/credentials/tesla-oauth-token.cred`
 *        - name: `TESLA_CRED_NAME` or `tesla-oauth-token.cred`
 *      Decrypted strictly in-process via `sudo systemd-creds decrypt` and re-sealed via
 *      `sudo systemd-creds encrypt` on token refresh (zero plaintext tokens written to disk).
 *
 * Transport security:
 *   - Uses `/usr/bin/curl --http2 --tlsv1.3 -K -`, feeding the Authorization header strictly
 *     over stdin pipe (never in argv).
 *   - Automatically refreshes expired OAuth2 access tokens against `auth.tesla.com/oauth2/v3/token`
 *     when within 120s of expiry or on HTTP 401.
 *   - Resets SIGPIPE and signal masks in forked children per Rattle's FFI runtime requirements.
 *   - Scrubs all sensitive buffers with `explicit_bzero` before returning.
 */

#define DEFAULT_CRED_NAME "tesla-oauth-token.cred"
#define DEFAULT_CRED_REL  "/.config/blue/credentials/tesla-oauth-token.cred"
#define OWNER_API_BASE    "https://owner-api.teslamotors.com/"
#define DEFAULT_SSO_BASE  "https://auth.tesla.com/"
#define MAX_CMD_OUT       (2 * 1024 * 1024)

static void secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        explicit_bzero(ptr, len);
    }
}

static bool resolve_cred_config(
    char *path_out, size_t path_cap,
    char *name_out, size_t name_cap,
    bool *is_plain_file_out
) {
    const char *plain = getenv("TESLA_TOKEN_FILE");
    if (plain && plain[0] != '\0') {
        int n = snprintf(path_out, path_cap, "%s", plain);
        if (n <= 0 || (size_t)n >= path_cap) return false;
        snprintf(name_out, name_cap, "%s", plain);
        *is_plain_file_out = true;
        return true;
    }

    *is_plain_file_out = false;
    const char *cname = getenv("TESLA_CRED_NAME");
    if (!cname || cname[0] == '\0') {
        cname = DEFAULT_CRED_NAME;
    }
    int nn = snprintf(name_out, name_cap, "%s", cname);
    if (nn <= 0 || (size_t)nn >= name_cap) return false;

    const char *cpath = getenv("TESLA_CRED_PATH");
    if (cpath && cpath[0] != '\0') {
        int pn = snprintf(path_out, path_cap, "%s", cpath);
        return pn > 0 && (size_t)pn < path_cap;
    }

    const char *home = getenv("HOME");
    if (!home || home[0] == '\0') return false;
    int pn = snprintf(path_out, path_cap, "%s%s", home, DEFAULT_CRED_REL);
    return pn > 0 && (size_t)pn < path_cap;
}

static int run_subprocess(
    const char *exe,
    char *const argv[],
    const uint8_t *stdin_data,
    size_t stdin_len,
    uint8_t **stdout_out,
    size_t *stdout_len_out
) {
    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (pipe(in_pipe) != 0) {
        return -1;
    }
    if (pipe(out_pipe) != 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return -1;
    }

    if (pid == 0) {
        /* Child: restore default signals (Rattle runtime ignores SIGPIPE). */
        signal(SIGPIPE, SIG_DFL);
        sigset_t empty;
        sigemptyset(&empty);
        sigprocmask(SIG_SETMASK, &empty, NULL);

        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);

        execv(exe, argv);
        _exit(127);
    }

    /* Parent */
    close(in_pipe[0]);
    close(out_pipe[1]);

    size_t written = 0;
    while (written < stdin_len) {
        ssize_t n = write(in_pipe[1], stdin_data + written, stdin_len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        written += (size_t)n;
    }
    close(in_pipe[1]);

    size_t cap = 4096;
    size_t len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap + 1);
    if (!buf) {
        close(out_pipe[0]);
        waitpid(pid, NULL, 0);
        return -2;
    }

    for (;;) {
        if (len + 4096 > cap) {
            if (cap >= MAX_CMD_OUT) {
                break;
            }
            size_t new_cap = cap * 2;
            if (new_cap > MAX_CMD_OUT) new_cap = MAX_CMD_OUT;
            uint8_t *nbuf = (uint8_t *)realloc(buf, new_cap + 1);
            if (!nbuf) {
                secure_zero(buf, cap);
                free(buf);
                close(out_pipe[0]);
                waitpid(pid, NULL, 0);
                return -2;
            }
            buf = nbuf;
            cap = new_cap;
        }
        ssize_t n = read(out_pipe[0], buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    close(out_pipe[0]);
    buf[len] = '\0';

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }

    if (stdout_out) {
        *stdout_out = buf;
    } else {
        secure_zero(buf, len);
        free(buf);
    }
    if (stdout_len_out) {
        *stdout_len_out = len;
    }

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -3;
}

/* Extract a JSON string value for a given key (handles escaped characters). */
static bool json_extract_string(const char *json, const char *key, char *out, size_t out_cap) {
    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return false;

    const char *p = strstr(json, pat);
    if (!p) return false;
    p += pn;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return false;
    p++;

    size_t i = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            char c = *p;
            if (c == 'n') c = '\n';
            else if (c == 'r') c = '\r';
            else if (c == 't') c = '\t';
            if (i + 1 >= out_cap) return false;
            out[i++] = c;
            p++;
        } else {
            if (i + 1 >= out_cap) return false;
            out[i++] = *p++;
        }
    }
    if (*p != '"') return false;
    out[i] = '\0';
    return true;
}

/* Extract a JSON integer/number (truncated to int64_t) for a given key. */
static bool json_extract_i64(const char *json, const char *key, int64_t *out) {
    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return false;

    const char *p = strstr(json, pat);
    if (!p) return false;
    p += pn;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;

    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    if (end == p) return false;
    *out = (int64_t)v;
    return true;
}

typedef struct {
    char email[256];
    char sso_base_url[256];
    char access_token[4096];
    char refresh_token[4096];
    char id_token[4096];
    int64_t expires_at;
    int64_t expires_in;
} TeslaCreds;

static int read_plain_file(const char *path, uint8_t **out_buf, size_t *out_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -10;

    size_t cap = 4096;
    size_t len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap + 1);
    if (!buf) {
        close(fd);
        return -2;
    }

    for (;;) {
        if (len + 4096 > cap) {
            if (cap >= 262144) break;
            size_t new_cap = cap * 2;
            uint8_t *nbuf = (uint8_t *)realloc(buf, new_cap + 1);
            if (!nbuf) {
                secure_zero(buf, cap);
                free(buf);
                close(fd);
                return -2;
            }
            buf = nbuf;
            cap = new_cap;
        }
        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            secure_zero(buf, cap);
            free(buf);
            close(fd);
            return -10;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    close(fd);
    buf[len] = '\0';
    *out_buf = buf;
    *out_len = len;
    return 0;
}

static int load_creds(TeslaCreds *creds) {
    memset(creds, 0, sizeof(*creds));

    char cred_path[1024];
    char cred_name[256];
    bool is_plain = false;
    if (!resolve_cred_config(cred_path, sizeof(cred_path), cred_name, sizeof(cred_name), &is_plain)) {
        return -9;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = 0;

    if (is_plain) {
        rc = read_plain_file(cred_path, &raw, &raw_len);
    } else {
        char name_flag[300];
        snprintf(name_flag, sizeof(name_flag), "--name=%s", cred_name);
        char *argv[] = {
            "sudo", "systemd-creds", "decrypt",
            name_flag,
            cred_path, "-", NULL
        };
        rc = run_subprocess("/usr/bin/sudo", argv, NULL, 0, &raw, &raw_len);
    }

    if (rc != 0 || !raw || raw_len == 0) {
        if (raw) {
            secure_zero(raw, raw_len);
            free(raw);
        }
        return -10;
    }

    const char *text = (const char *)raw;
    if (!json_extract_string(text, "email", creds->email, sizeof(creds->email))) {
        creds->email[0] = '\0';
    }
    if (!json_extract_string(text, "sso_base_url", creds->sso_base_url, sizeof(creds->sso_base_url))) {
        snprintf(creds->sso_base_url, sizeof(creds->sso_base_url), DEFAULT_SSO_BASE);
    }
    bool has_access = json_extract_string(text, "access_token", creds->access_token, sizeof(creds->access_token));
    bool has_refresh = json_extract_string(text, "refresh_token", creds->refresh_token, sizeof(creds->refresh_token));
    json_extract_string(text, "id_token", creds->id_token, sizeof(creds->id_token));
    if (!json_extract_i64(text, "expires_at", &creds->expires_at)) {
        creds->expires_at = 0;
    }
    if (!json_extract_i64(text, "expires_in", &creds->expires_in)) {
        creds->expires_in = 28800;
    }

    secure_zero(raw, raw_len);
    free(raw);

    if (!has_access && !has_refresh) {
        return -11;
    }
    return 0;
}

static int save_creds(const TeslaCreds *creds) {
    char cred_path[1024];
    char cred_name[256];
    bool is_plain = false;
    if (!resolve_cred_config(cred_path, sizeof(cred_path), cred_name, sizeof(cred_name), &is_plain)) {
        return -9;
    }

    size_t cap = 16384;
    char *buf = (char *)malloc(cap);
    if (!buf) return -12;

    int n = snprintf(
        buf, cap,
        "{\"email\":\"%s\",\"sso_base_url\":\"%s\",\"token\":{"
        "\"access_token\":\"%s\",\"refresh_token\":\"%s\",\"id_token\":\"%s\","
        "\"token_type\":\"Bearer\",\"expires_in\":%lld,\"expires_at\":%lld}}",
        creds->email,
        creds->sso_base_url,
        creds->access_token,
        creds->refresh_token,
        creds->id_token,
        (long long)creds->expires_in,
        (long long)creds->expires_at
    );
    if (n <= 0 || (size_t)n >= cap) {
        secure_zero(buf, cap);
        free(buf);
        return -13;
    }

    if (is_plain) {
        int fd = open(cred_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
            secure_zero(buf, cap);
            free(buf);
            return -14;
        }
        size_t written = 0;
        while (written < (size_t)n) {
            ssize_t w = write(fd, buf + written, (size_t)n - written);
            if (w < 0) {
                if (errno == EINTR) continue;
                close(fd);
                secure_zero(buf, cap);
                free(buf);
                return -14;
            }
            written += (size_t)w;
        }
        fchmod(fd, 0600);
        close(fd);
        secure_zero(buf, cap);
        free(buf);
        return 0;
    }

    char name_flag[300];
    snprintf(name_flag, sizeof(name_flag), "--name=%s", cred_name);
    char *argv[] = {
        "sudo", "systemd-creds", "encrypt",
        name_flag,
        "-", cred_path, NULL
    };
    int rc = run_subprocess("/usr/bin/sudo", argv, (const uint8_t *)buf, (size_t)n, NULL, NULL);
    secure_zero(buf, cap);
    free(buf);
    if (rc != 0) return -14;

    char owner[64];
    snprintf(owner, sizeof(owner), "%u:%u", (unsigned)getuid(), (unsigned)getgid());
    char *chown_argv[] = {"sudo", "chown", owner, cred_path, NULL};
    run_subprocess("/usr/bin/sudo", chown_argv, NULL, 0, NULL, NULL);
    char *chmod_argv[] = {"sudo", "chmod", "600", cred_path, NULL};
    run_subprocess("/usr/bin/sudo", chmod_argv, NULL, 0, NULL, NULL);
    return 0;
}

static int refresh_creds_inplace(TeslaCreds *creds) {
    if (creds->refresh_token[0] == '\0') {
        return -20;
    }

    char token_url[512];
    size_t blen = strlen(creds->sso_base_url);
    if (blen > 0 && creds->sso_base_url[blen - 1] == '/') {
        snprintf(token_url, sizeof(token_url), "%soauth2/v3/token", creds->sso_base_url);
    } else {
        snprintf(token_url, sizeof(token_url), "%s/oauth2/v3/token", creds->sso_base_url);
    }

    size_t body_cap = 8192;
    char *body = (char *)malloc(body_cap);
    if (!body) return -21;

    int bn = snprintf(
        body, body_cap,
        "{\"grant_type\":\"refresh_token\",\"client_id\":\"ownerapi\","
        "\"refresh_token\":\"%s\",\"scope\":\"openid email offline_access\"}",
        creds->refresh_token
    );
    if (bn <= 0 || (size_t)bn >= body_cap) {
        secure_zero(body, body_cap);
        free(body);
        return -22;
    }

    char *argv[] = {
        "curl", "-sS", "--http2", "--tlsv1.3",
        "-X", "POST",
        "-H", "Content-Type: application/json",
        "-H", "Accept: application/json",
        "-H", "User-Agent: TeslaPy/2.9.2",
        "--data-binary", "@-",
        token_url, NULL
    };

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    int rc = run_subprocess("/usr/bin/curl", argv, (const uint8_t *)body, (size_t)bn, &resp, &resp_len);
    secure_zero(body, body_cap);
    free(body);

    if (rc != 0 || !resp || resp_len == 0) {
        if (resp) {
            secure_zero(resp, resp_len);
            free(resp);
        }
        return -23;
    }

    char new_access[4096] = {0};
    char new_refresh[4096] = {0};
    char new_id[4096] = {0};
    int64_t expires_in = 28800;

    bool ok = json_extract_string((const char *)resp, "access_token", new_access, sizeof(new_access));
    bool has_ref = json_extract_string((const char *)resp, "refresh_token", new_refresh, sizeof(new_refresh));
    bool has_id = json_extract_string((const char *)resp, "id_token", new_id, sizeof(new_id));
    json_extract_i64((const char *)resp, "expires_in", &expires_in);

    secure_zero(resp, resp_len);
    free(resp);

    if (!ok) {
        secure_zero(new_access, sizeof(new_access));
        secure_zero(new_refresh, sizeof(new_refresh));
        secure_zero(new_id, sizeof(new_id));
        return -24;
    }

    snprintf(creds->access_token, sizeof(creds->access_token), "%s", new_access);
    if (has_ref && new_refresh[0] != '\0') {
        snprintf(creds->refresh_token, sizeof(creds->refresh_token), "%s", new_refresh);
    }
    if (has_id && new_id[0] != '\0') {
        snprintf(creds->id_token, sizeof(creds->id_token), "%s", new_id);
    }
    creds->expires_in = expires_in;
    creds->expires_at = (int64_t)time(NULL) + expires_in;

    secure_zero(new_access, sizeof(new_access));
    secure_zero(new_refresh, sizeof(new_refresh));
    secure_zero(new_id, sizeof(new_id));

    return save_creds(creds);
}

static int exec_owner_api_once(
    const TeslaCreds *creds,
    const char *method,
    const char *path,
    const char *body,
    size_t body_len,
    uint8_t **out_resp,
    size_t *out_len,
    long *http_status_out
) {
    char url[1024];
    if (strncmp(path, "https://", 8) == 0) {
        snprintf(url, sizeof(url), "%s", path);
    } else if (path[0] == '/') {
        snprintf(url, sizeof(url), "%s%s", OWNER_API_BASE, path + 1);
    } else {
        snprintf(url, sizeof(url), "%s%s", OWNER_API_BASE, path);
    }

    /* Build curl -K - config via stdin so Authorization never appears in argv. */
    size_t cfg_cap = 8192 + body_len * 2;
    char *cfg = (char *)malloc(cfg_cap);
    if (!cfg) return -30;

    int cn = snprintf(
        cfg, cfg_cap,
        "header = \"Authorization: Bearer %s\"\n"
        "header = \"User-Agent: TeslaPy/2.9.2\"\n"
        "header = \"X-Tesla-User-Agent: TeslaApp/4.10.0\"\n"
        "header = \"Accept: application/json\"\n"
        "%s",
        creds->access_token,
        (body && body_len > 0) ? "header = \"Content-Type: application/json\"\n" : ""
    );
    if (cn <= 0 || (size_t)cn >= cfg_cap) {
        secure_zero(cfg, cfg_cap);
        free(cfg);
        return -31;
    }

    if (body && body_len > 0) {
        size_t pos = (size_t)cn;
        const char *prefix = "data-raw = \"";
        size_t plen = strlen(prefix);
        if (pos + plen + body_len * 2 + 4 >= cfg_cap) {
            secure_zero(cfg, cfg_cap);
            free(cfg);
            return -32;
        }
        memcpy(cfg + pos, prefix, plen);
        pos += plen;
        for (size_t i = 0; i < body_len; i++) {
            char c = body[i];
            if (c == '"' || c == '\\') {
                cfg[pos++] = '\\';
                cfg[pos++] = c;
            } else if (c == '\n' || c == '\r') {
                cfg[pos++] = ' ';
            } else {
                cfg[pos++] = c;
            }
        }
        cfg[pos++] = '"';
        cfg[pos++] = '\n';
        cfg[pos] = '\0';
        cn = (int)pos;
    }

    char *argv[] = {
        "curl", "-sS", "--http2", "--tlsv1.3",
        "-X", (char *)method,
        "-w", "\n%{http_code}",
        "-K", "-",
        url, NULL
    };

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    int rc = run_subprocess("/usr/bin/curl", argv, (const uint8_t *)cfg, (size_t)cn, &raw, &raw_len);
    secure_zero(cfg, cfg_cap);
    free(cfg);

    if (rc != 0 || !raw) {
        if (raw) {
            secure_zero(raw, raw_len);
            free(raw);
        }
        return -33;
    }

    /* Split trailing "\n<http_code>" */
    long http_code = 0;
    size_t body_out_len = raw_len;
    for (size_t i = raw_len; i > 0; i--) {
        if (raw[i - 1] == '\n') {
            http_code = strtol((const char *)(raw + i), NULL, 10);
            body_out_len = i - 1;
            raw[body_out_len] = '\0';
            break;
        }
    }

    if (http_status_out) *http_status_out = http_code;
    *out_resp = raw;
    *out_len = body_out_len;
    return 0;
}

/*
 * Rattle FFI entrypoint:
 *   safe fn tesla_api_request(method: &[u8], path: &[u8], body: &[u8], out: &mut [u8]) -> i64
 */
int64_t tesla_api_request(
    const uint8_t *method_ptr, size_t method_len,
    const uint8_t *path_ptr, size_t path_len,
    const uint8_t *body_ptr, size_t body_len,
    uint8_t *out_ptr, size_t out_cap
) {
    if (!method_ptr || method_len == 0 || method_len >= 16) return -1;
    if (!path_ptr || path_len == 0 || path_len >= 900) return -2;
    if (!out_ptr || out_cap == 0) return -3;

    char method[16];
    memcpy(method, method_ptr, method_len);
    method[method_len] = '\0';

    char path[960];
    memcpy(path, path_ptr, path_len);
    path[path_len] = '\0';

    TeslaCreds creds;
    int rc = load_creds(&creds);
    if (rc != 0) {
        secure_zero(&creds, sizeof(creds));
        return (int64_t)rc;
    }

    /* Proactive refresh if within 120s of expiry */
    int64_t now = (int64_t)time(NULL);
    if (creds.expires_at > 0 && now + 120 >= creds.expires_at) {
        refresh_creds_inplace(&creds);
    }

    uint8_t *resp = NULL;
    size_t resp_len = 0;
    long http_code = 0;
    rc = exec_owner_api_once(&creds, method, path, (const char *)body_ptr, body_len, &resp, &resp_len, &http_code);

    /* Automatic retry once on 401 after refreshing token */
    if (rc == 0 && http_code == 401) {
        free(resp);
        resp = NULL;
        resp_len = 0;
        if (refresh_creds_inplace(&creds) == 0) {
            rc = exec_owner_api_once(&creds, method, path, (const char *)body_ptr, body_len, &resp, &resp_len, &http_code);
        }
    }

    secure_zero(&creds, sizeof(creds));

    if (rc != 0 || !resp) {
        if (resp) free(resp);
        return (int64_t)rc;
    }

    size_t to_copy = resp_len < out_cap ? resp_len : out_cap;
    memcpy(out_ptr, resp, to_copy);
    free(resp);

    if (http_code >= 200 && http_code < 300) {
        return (int64_t)to_copy;
    }
    return -(1000 + (int64_t)http_code);
}

/*
 * Rattle FFI entrypoint:
 *   safe fn tesla_refresh_token(out: &mut [u8]) -> i64
 */
int64_t tesla_refresh_token(uint8_t *out_ptr, size_t out_cap) {
    if (!out_ptr || out_cap == 0) return -1;

    char cred_path[1024];
    char cred_name[256];
    bool is_plain = false;
    if (!resolve_cred_config(cred_path, sizeof(cred_path), cred_name, sizeof(cred_name), &is_plain)) {
        return -9;
    }

    TeslaCreds creds;
    int rc = load_creds(&creds);
    if (rc != 0) {
        secure_zero(&creds, sizeof(creds));
        return (int64_t)rc;
    }

    rc = refresh_creds_inplace(&creds);
    int64_t exp_in = creds.expires_in;
    secure_zero(&creds, sizeof(creds));

    if (rc != 0) {
        return (int64_t)rc;
    }

    int n = snprintf(
        (char *)out_ptr, out_cap,
        "Refreshed Tesla OAuth token and saved %s (expires_in=%llds)",
        cred_name, (long long)exp_in
    );
    if (n < 0) return -40;
    return (int64_t)((size_t)n < out_cap ? (size_t)n : out_cap - 1);
}
