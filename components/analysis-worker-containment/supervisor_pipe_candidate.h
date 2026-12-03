/* I_Mortal trusted single-threaded supervisor pipe creation candidate.
 * NOT wired, compiled, independently admitted or a worker/model-callable API.
 * No process launch, authority lookup, credentials or descriptor-content reads.
 * Requires the real supervisor's pre-thread spawn/retirement/epoch ownership.
 */
#ifndef I_MORTAL_SUPERVISOR_PIPE_CANDIDATE_H
#define I_MORTAL_SUPERVISOR_PIPE_CANDIDATE_H
#include "pipe_inventory_candidate.h"

struct imortal_supervisor_pipe_candidate {
    unsigned used,created,child_prepared,parent_prepared,request_transferred;
    int child[3],parent[3],mapped_child[3];
    struct imortal_pipe_identity expected[3];
};

/* Only after initialization by create below. Caller owns these exact handles;
 * never pass copied/untrusted structs or call after external descriptor reuse. */
static void imortal_supervisor_pipe_close(struct imortal_supervisor_pipe_candidate *state) {
    if(!state || !state->used)return;
    for(int i=0;i<3;i++) {
        int child=state->child[i],parent=state->parent[i],mapped=state->mapped_child[i];
        state->child[i]=state->parent[i]=state->mapped_child[i]=-1;
        if(child>=0)close(child);
        if(parent>=0)close(parent);
        if(mapped>=0)close(mapped);
    }
    state->created=0;
    memset(state->expected,0,sizeof(state->expected));
}

/* Internal allocation scope: on failure both local ends are closed here;
 * success transfers both ends explicitly through the owning output slots. */
static int imortal_supervisor_pipe_make_pair(int *child,int *parent,
        struct imortal_pipe_identity *expected,int role) {
    int ends[2];
    if(pipe2(ends,O_CLOEXEC|O_NONBLOCK))return 0;
    struct stat metadata,other;
    struct statfs filesystem;
    int child_fd=role==0?ends[0]:ends[1];
    int parent_fd=role==0?ends[1]:ends[0];
    if(ends[0]<3 || ends[1]<3
        || fstat(child_fd,&metadata) || fstat(parent_fd,&other)
        || fstatfs(child_fd,&filesystem) || filesystem.f_type!=PIPEFS_MAGIC
        || !S_ISFIFO(metadata.st_mode) || metadata.st_uid!=getuid()
        || metadata.st_dev!=other.st_dev || metadata.st_ino!=other.st_ino) {
        close(ends[0]);close(ends[1]);return 0;
    }
    *child=child_fd;*parent=parent_fd;
    *expected=(struct imortal_pipe_identity){metadata.st_dev,metadata.st_ino,metadata.st_uid};
    return 1;
}

/* Zero-initialize fresh state once in a dedicated nonroot single-thread process.
 * All attempts burn state; close cannot reset it into reusable launch authority.
 * A future supervisor must enforce single-threaded ownership independently. */
static int imortal_supervisor_pipe_create(struct imortal_supervisor_pipe_candidate *state) {
    if(!state || state->used)return 0;
    state->used=1;state->created=state->child_prepared=state->parent_prepared=state->request_transferred=0;
    memset(state->expected,0,sizeof(state->expected));
    for(int i=0;i<3;i++)state->child[i]=state->parent[i]=state->mapped_child[i]=-1;
    if(getuid()==0 || getuid()!=geteuid() || getgid()!=getegid())return 0;
    for(int i=0;i<3;i++)if(fcntl(i,F_GETFD)<0)return 0;
    for(int i=0;i<3;i++) {
        /* Worker reads requests on 0 and writes results/public outcomes on 1/2.
         * Parent owns the inverse ends. All raw handles are close-on-exec. */
        if(!imortal_supervisor_pipe_make_pair(&state->child[i],&state->parent[i],
                &state->expected[i],i))goto deny;
        for(int j=0;j<i;j++)
            if(state->expected[j].device==state->expected[i].device
                && state->expected[j].inode==state->expected[i].inode)goto deny;
    }
    state->created=1;
    return 1;
deny:
    imortal_supervisor_pipe_close(state);
    return 0;
}

/* CHILD copy only, after approved spawn and before any untrusted code/threads.
 * The child's state/expected identities originate before spawn, not a wire claim.
 * This does not enumerate/close unrelated inherited supervisor handles: native
 * preparation must close those first, and the final inventory rejects leftovers.
 * Mapping failure requires immediate child termination, never a fallback entry. */
static int imortal_supervisor_pipe_prepare_child(struct imortal_supervisor_pipe_candidate *state) {
    if(!state || !state->used || !state->created || state->child_prepared || state->parent_prepared)return 0;
    for(int i=0;i<3;i++)if(state->mapped_child[i]!=-1)return 0;
    state->child_prepared=1;
    for(int i=0;i<3;i++) {
        if(state->child[i]<3)goto deny;
        int mapped_fd=dup2(state->child[i],i);
        if(mapped_fd<0)goto deny;
        state->mapped_child[i]=mapped_fd;
        if(mapped_fd!=i) {
            /* A nonnegative duplication result is an owned returned handle.
             * Reject an ABI mismatch without abandoning that returned handle. */
            goto deny;
        }
    }
    for(int i=0;i<3;i++) {
        int child=state->child[i],parent=state->parent[i];
        state->child[i]=state->parent[i]=-1;
        int child_closed=close(child),parent_closed=close(parent);
        if(child_closed || parent_closed)goto deny;
    }
    if(!imortal_pipe_inventory_candidate(state->expected))goto deny;
    return 1;
deny:
    /* Caller still must terminate immediately; do not leave earlier mapped
     * standard descriptors alive while reporting a later mapping failure. */
    imortal_supervisor_pipe_close(state);
    return 0;
}

/* PARENT copy only. Must close child-only ends before releasing the blocked
 * child. Keep parent endpoints under the same supervisor until retirement. */
static int imortal_supervisor_pipe_prepare_parent(struct imortal_supervisor_pipe_candidate *state) {
    if(!state || !state->used || !state->created || state->parent_prepared || state->child_prepared)return 0;
    for(int i=0;i<3;i++)if(state->mapped_child[i]!=-1)return 0;
    state->parent_prepared=1;
    for(int i=0;i<3;i++) {
        int child=state->child[i];state->child[i]=-1;
        if(child<3 || close(child)) {
            imortal_supervisor_pipe_close(state);
            return 0;
        }
    }
    return 1;
}

/* Trusted PARENT ownership transfer only, never a wire/model-callable API.
 * Returns the sole owned request writer, or -1. The caller must transfer it
 * directly into its accepted one-use endpoint or close it on failure. State
 * cleanup forgets this number BEFORE return and never closes it afterward.
 * This cannot detect external copies/duplication or establish child identity;
 * independently admitted single-thread factory/topology remain mandatory.
 */
static int imortal_supervisor_pipe_take_request(struct imortal_supervisor_pipe_candidate *state) {
    if(!state || !state->used || !state->created || !state->parent_prepared
        || state->child_prepared || state->request_transferred)return -1;
    for(int i=0;i<3;i++)if(state->mapped_child[i]!=-1)return -1;
    state->request_transferred=1;
    int fd=state->parent[0];
    struct stat metadata;
    struct statfs filesystem;
    if(fd<3 || getuid()==0 || getuid()!=geteuid() || getgid()!=getegid()
        || fcntl(fd,F_GETFL)!=(O_WRONLY|O_NONBLOCK)
        || fcntl(fd,F_GETFD)!=FD_CLOEXEC
        || fstat(fd,&metadata) || fstatfs(fd,&filesystem)
        || filesystem.f_type!=PIPEFS_MAGIC || !S_ISFIFO(metadata.st_mode)
        || metadata.st_uid!=getuid() || metadata.st_uid!=state->expected[0].owner
        || metadata.st_dev!=state->expected[0].device
        || metadata.st_ino!=state->expected[0].inode) {
        imortal_supervisor_pipe_close(state);
        return -1;
    }
    state->parent[0]=-1;
    return fd;
}
#endif
