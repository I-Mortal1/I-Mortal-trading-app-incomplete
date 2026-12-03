#include "I_Mortal_sql_tls_peer.h"
#include <string.h>
#include <time.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

_Static_assert(sizeof(time_t) >= 8, "I_Mortal requires 64-bit certificate time");

int I_Mortal_sql_tls_peer_check(const SSL *ssl,
                              const unsigned char expected_ca_sha256[32],
                              uint64_t now_ms)
{
    unsigned char pin[32], observed[EVP_MAX_MD_SIZE];
    unsigned int digest_size = 0;
    unsigned int nonzero = 0;
    STACK_OF(X509) *chain;
    X509 *leaf, *root, *certificate;
    ASN1_TIME *now = NULL;
    int count, i, before, after, version, accepted = 0;
    time_t seconds;

    if (ssl == NULL || expected_ca_sha256 == NULL || now_ms < 1000 ||
        now_ms > UINT64_C(253402300799000)) return 0;
    memcpy(pin, expected_ca_sha256, sizeof(pin));
    for (i = 0; i < 32; ++i) nonzero |= pin[i];
    if (nonzero == 0 || SSL_is_server(ssl) != 0 ||
        SSL_is_init_finished(ssl) != 1 || SSL_session_reused(ssl) != 0 ||
        SSL_get_shutdown(ssl) != 0 ||
        (SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER) == 0 ||
        SSL_get_verify_result(ssl) != X509_V_OK) return 0;
    version = SSL_version(ssl);
    if (version != TLS1_2_VERSION && version != TLS1_3_VERSION) return 0;
    leaf = SSL_get0_peer_certificate(ssl);
    chain = SSL_get0_verified_chain(ssl);
    if (leaf == NULL || chain == NULL) return 0;
    count = sk_X509_num(chain);
    if (count < 2 || count > 8 || sk_X509_value(chain, 0) == NULL ||
        X509_cmp(leaf, sk_X509_value(chain, 0)) != 0 ||
        X509_check_purpose(leaf, X509_PURPOSE_SSL_SERVER, 0) != 1) return 0;
    root = sk_X509_value(chain, count - 1);
    if (root == NULL || X509_check_ca(root) <= 0 ||
        X509_digest(root, EVP_sha256(), observed, &digest_size) != 1 ||
        digest_size != 32 || CRYPTO_memcmp(pin, observed, 32) != 0) return 0;
    seconds = (time_t)(now_ms / 1000);
    if ((uint64_t)seconds != now_ms / 1000) return 0;
    now = ASN1_TIME_set(NULL, seconds);
    if (now == NULL) return 0;
    for (i = 0; i < count; ++i) {
        certificate = sk_X509_value(chain, i);
        if (certificate == NULL || X509_get0_notBefore(certificate) == NULL ||
            X509_get0_notAfter(certificate) == NULL) goto done;
        before = ASN1_TIME_compare(X509_get0_notBefore(certificate), now);
        after = ASN1_TIME_compare(X509_get0_notAfter(certificate), now);
        /* Explicit allow sets reject parse error -2. Expiry equality denies. */
        if ((before != -1 && before != 0) || after != 1) goto done;
    }
    accepted = 1;
done:
    ASN1_TIME_free(now);
    return accepted;
}
