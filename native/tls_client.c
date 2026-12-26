/* Trusted local OpenSSL adapter for the NET11 experimental resource ABI.
 * SSL state never crosses a Yavo thread or owns a socket. A bounded BIO pair
 * transports ciphertext, one synchronous operation at a time. No public FFI
 * or arbitrary pointers, global callback registration or custom crypto. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

#if OPENSSL_VERSION_MAJOR != 3 || OPENSSL_VERSION_MINOR != 5 || OPENSSL_VERSION_PATCH != 10
#error P16 TLS build requires the explicitly locked OpenSSL 3.5.10 headers
#endif

enum { BIO_CAP = 65536, CHUNK = 8192, WIRE = 16384 };
enum { HANDSHAKE, FEED, DRAIN, WRITE, READ, CLOSE_SEND, WINDOW };
enum { WANT_READ, WANT_WRITE, DONE, EOF_NOTIFY };
typedef struct {
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *wire;
    int ready;
    int dead;
} Client;

void yavo_native_proxy_tls_drop(void *state) {
    Client *c = state;
    if (!c) return;
    SSL_free(c->ssl);
    BIO_free(c->wire);
    SSL_CTX_free(c->ctx);
    free(c);
}

static int32_t fail(Client *c, int32_t status) {
    c->dead = 1;
    return status;
}
static int space(uint8_t b) {
    return b == ' ' || b == '\t' || b == '\r' || b == '\n';
}

int32_t yavo_native_proxy_tls_open(const uint8_t *in, uint64_t n, void **out) {
    if (n < 4 || n > 65536 || !in[0] || in[0] >= n - 1) return -41;
    unsigned len = in[0];
    char hostname[256];
    for (unsigned i = 0; i < len; ++i) {
        uint8_t x = in[i + 1];
        if (!(x >= 'a' && x <= 'z') && !(x >= 'A' && x <= 'Z') &&
            !(x >= '0' && x <= '9') && x != '.' && x != '-') return -41;
        hostname[i] = (char)x;
    }
    hostname[len] = 0;
    const uint8_t *pem = in + 1 + len;
    size_t pem_len = (size_t)(n - 1 - len);
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    if (pem_len < sizeof begin - 1 || memcmp(pem, begin, sizeof begin - 1)) return -43;

    Client *c = calloc(1, sizeof *c);
    if (!c) return -42;
    *out = c; /* NET11 drops every destroyable partial state on failure. */
    if (OpenSSL_version_num() != OPENSSL_VERSION_NUMBER ||
        !OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) return -42;
    ERR_clear_error();
    c->ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ctx) return -42;
    if (!SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION) ||
        !SSL_CTX_set_max_proto_version(c->ctx, TLS1_3_VERSION)) return -42;
    SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(c->ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(c->ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_max_cert_list(c->ctx, 65536);
    SSL_CTX_set_mode(c->ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (!SSL_CTX_set_max_early_data(c->ctx, 0)) return -42;

    BIO *ca = BIO_new_mem_buf(pem, (int)pem_len);
    if (!ca) return -42;
    X509 *cert = PEM_read_bio_X509(ca, NULL, NULL, NULL);
    int clean = cert != NULL;
    uint8_t rest[256];
    while (clean && BIO_ctrl_pending(ca)) {
        int got = BIO_read(ca, rest, sizeof rest);
        if (got <= 0) { clean = 0; break; }
        for (int i = 0; i < got; ++i) if (!space(rest[i])) clean = 0;
    }
    BIO_free(ca);
    if (!cert || !clean || X509_check_ca(cert) <= 0) { X509_free(cert); return -43; }
    int trusted = X509_STORE_add_cert(SSL_CTX_get_cert_store(c->ctx), cert);
    X509_free(cert);
    if (!trusted) return -43;

    c->ssl = SSL_new(c->ctx);
    if (!c->ssl) return -42;
    SSL_set_hostflags(c->ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS);
    if (!SSL_set1_host(c->ssl, hostname) || !SSL_set_tlsext_host_name(c->ssl, hostname)) return -43;
    BIO *inside = NULL;
    if (!BIO_new_bio_pair(&inside, BIO_CAP, &c->wire, BIO_CAP)) {
        BIO_free(inside);
        return -42;
    }
    SSL_set_bio(c->ssl, inside, inside); /* SSL owns inside; Client owns wire. */
    SSL_set_connect_state(c->ssl);
    return 0;
}

/* Fetch SSL_get_error immediately on the thread performing the operation.
 * EOF is an authenticated peer close_notify, never a raw socket EOF. */
static int32_t step_error(Client *c, int ret, uint8_t *out, uint64_t *written, int read_op) {
    int error = SSL_get_error(c->ssl, ret);
    if (error == SSL_ERROR_WANT_READ) out[0] = WANT_READ;
    else if (error == SSL_ERROR_WANT_WRITE) out[0] = WANT_WRITE;
    else if (read_op && error == SSL_ERROR_ZERO_RETURN) out[0] = EOF_NOTIFY;
    else return fail(c, -46);
    *written = 1;
    return 0;
}

int32_t yavo_native_proxy_tls_apply(void *state, const uint8_t *in, uint64_t n,
                                    uint8_t *out, uint64_t cap, uint64_t *written) {
    Client *c = state;
    if (!c || !c->ssl || !c->wire || c->dead || !n || n > WIRE + 1 || cap > WIRE) return -44;
    uint8_t op = in[0];
    if (op == FEED) {
        if (n <= 1 || cap != 0 || n - 1 > (uint64_t)BIO_ctrl_get_write_guarantee(c->wire))
            return fail(c, -44);
        if (BIO_write(c->wire, in + 1, (int)(n - 1)) != (int)(n - 1)) return fail(c, -45);
        *written = 0;
        return 0;
    }
    if (op == DRAIN) {
        if (n != 1 || cap == 0) return fail(c, -44);
        size_t pending = BIO_ctrl_pending(c->wire);
        if (pending > BIO_CAP) return fail(c, -45);
        if (pending > cap) pending = (size_t)cap;
        if (pending && BIO_read(c->wire, out, (int)pending) != (int)pending) return fail(c, -45);
        *written = (uint64_t)pending;
        return 0;
    }
    if (op == WINDOW) {
        if (n != 1 || cap != 4) return fail(c, -44);
        size_t count = BIO_ctrl_get_write_guarantee(c->wire);
        if (count > BIO_CAP) return fail(c, -45);
        out[0] = (uint8_t)(count >> 24);
        out[1] = (uint8_t)(count >> 16);
        out[2] = (uint8_t)(count >> 8);
        out[3] = (uint8_t)count;
        *written = 4;
        return 0;
    }
    ERR_clear_error();
    if (op == HANDSHAKE) {
        if (n != 1 || cap != 1 || c->ready) return fail(c, -44);
        int ret = SSL_do_handshake(c->ssl);
        if (ret != 1) return step_error(c, ret, out, written, 0);
        X509 *peer = SSL_get1_peer_certificate(c->ssl);
        if (!peer || SSL_get_verify_result(c->ssl) != X509_V_OK) {
            X509_free(peer);
            return fail(c, -46);
        }
        X509_free(peer);
        c->ready = 1;
        out[0] = DONE;
        *written = 1;
        return 0;
    }
    if (!c->ready) return fail(c, -46);
    if (op == WRITE) {
        if (n <= 1 || n > CHUNK + 1 || cap != 1 || (SSL_get_shutdown(c->ssl) & SSL_SENT_SHUTDOWN))
            return fail(c, -44);
        size_t sent = 0;
        int ret = SSL_write_ex(c->ssl, in + 1, (size_t)(n - 1), &sent);
        if (ret != 1) return step_error(c, ret, out, written, 0);
        if (sent != n - 1) return fail(c, -47);
        out[0] = DONE; *written = 1;
        return 0;
    }
    if (op == READ) {
        if (n != 1 || cap < 2 || cap > CHUNK + 1) return fail(c, -44);
        size_t got = 0;
        int ret = SSL_read_ex(c->ssl, out + 1, (size_t)(cap - 1), &got);
        if (ret != 1) return step_error(c, ret, out, written, 1);
        if (!got || got > cap - 1) return fail(c, -48);
        out[0] = DONE; *written = (uint64_t)got + 1;
        return 0;
    }
    if (op == CLOSE_SEND) {
        if (n != 1 || cap != 1) return fail(c, -44);
        int ret = SSL_shutdown(c->ssl);
        /* A successful first shutdown sends close_notify; keep reading
         * the other direction, do not wait inside SSL_shutdown. */
        if (ret >= 0 && (SSL_get_shutdown(c->ssl) & SSL_SENT_SHUTDOWN)) {
            out[0] = DONE; *written = 1;
            return 0;
        }
        return step_error(c, ret, out, written, 0);
    }
    return fail(c, -44);
}
