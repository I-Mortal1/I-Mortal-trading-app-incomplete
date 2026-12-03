#ifndef IMORTAL_SEALED_STORE_H
#define IMORTAL_SEALED_STORE_H
#include <stddef.h>
#include "ed25519_core.h"
/* Trusted factory supplies an already-open private directory. Ciphertext only.
 * These results NEVER constitute current-record authority or permission to forget.
 * UNCERTAIN means a target may exist: reconcile with independent durable root;
 * never retry, roll back, or erase the only private handle automatically. */
enum imortal_store_result { IMORTAL_STORE_DENIED=0,
    IMORTAL_STORE_DURABLE=1, IMORTAL_STORE_UNCERTAIN=2 };
int imortal_sealed_publish(int directory, const unsigned char digest[32],
    const unsigned char *ciphertext, size_t length);
int imortal_sealed_read(int directory, const unsigned char digest[32],
    unsigned char ciphertext[IMORTAL_SEALED_MAX], size_t *length);
/* Explicit confirmation of an externally selected digest, never discovery or
 * retry of publication. Re-syncs an existing exact record; does not choose the
 * current revision, clean orphans, reset authority or authorize key release.
 * Outputs are empty on DENIED/UNCERTAIN. Independent root reconciliation remains
 * mandatory even when this returns DURABLE. */
int imortal_sealed_confirm(int directory, const unsigned char digest[32],
    unsigned char ciphertext[IMORTAL_SEALED_MAX], size_t *length);
#endif
