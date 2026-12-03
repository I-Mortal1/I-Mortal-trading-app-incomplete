#ifndef IMORTAL_SEALED_LIFECYCLE_H
#define IMORTAL_SEALED_LIFECYCLE_H
#include "sealed_store.h"
/* Internal native v1 commit contract; public metadata only, passed by value.
 * The independent provider must authenticate workload/operation and atomically
 * compare the previous record before committing this exact new record. An
 * acknowledgement is not a replacement for the core's current-record gate. */
struct imortal_record_commit_request {
    unsigned protocol_version;
    uint64_t previous_revision;
    unsigned char previous_envelope_digest[32];
    struct imortal_engine_operation seal_operation;
    struct imortal_committed_record next;
};
typedef int (*imortal_record_commit)(struct imortal_record_commit_request,
    struct imortal_engine_operation *forget_operation,void *);
enum imortal_lifecycle_result { IMORTAL_LIFECYCLE_DENIED=0,
    IMORTAL_LIFECYCLE_COMPLETE=1,IMORTAL_LIFECYCLE_UNCERTAIN=2 };
/* No retries, discovery, authority reset or key creation. The seal operation and
 * revision burn rules make an unsuccessful attempt non-reusable. COMPLETE means
 * this operation finished; it is not deployment or live-transaction approval. */
int imortal_sealed_persist_and_forget(int directory,
    const struct imortal_engine_operation *seal_operation,uint64_t revision,
    uint64_t previous_revision,const unsigned char previous_digest[32],
    imortal_record_commit,void *);
int imortal_sealed_restore_record(int directory,
    const struct imortal_engine_operation *restore_operation);
#endif
