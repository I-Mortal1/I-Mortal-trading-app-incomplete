//go:build linux && !android

package stagedreplay

// replayLifecycleState is internal integration metadata, never admission or a
// caller-visible capability. The independent supervisor must own actual state.
// A valid edge proves neither the prior state nor that its authority exists.
type replayLifecycleState uint8

const (
 replayLaunchNew replayLifecycleState = iota
 replayAuthorizationReserved
 replayChildStaged
 replayDescriptorsVerified
 replayIndependentlyAdmitted
 replayOneExchange
 replayRetiring
 replayRetired
)

// replayLifecycleTransitionAllowed validates only the closed design graph.
// It performs no IO, state mutation, callbacks, descriptor transfer or release.
// RETIRING -> RETIRED additionally requires independently verified whole-group
// exit and owned-handle cleanup in the unimplemented supervisor; this predicate
// cannot establish either fact. No root, key, signing or policy access is added.
func replayLifecycleTransitionAllowed(from, to replayLifecycleState) bool {
 if from > replayRetired || to > replayRetired || from == to || from == replayRetired {
  return false
 }
 if to == replayRetiring {
  return from < replayRetiring
 }
 if from == replayRetiring {
  return to == replayRetired
 }
 return from < replayOneExchange && to == from+1
}
