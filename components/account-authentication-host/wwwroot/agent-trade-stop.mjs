export async function stopAgentConnections(request, connections, matches) {
 const ids = [...new Set(connections.filter(matches).map(({connectionId}) => connectionId))];
 const outcomes = await Promise.allSettled(ids.map(async connectionId => {
  const result = await request('agent-stop', {connectionId});
  if (result?.connectionId !== connectionId || result.authorizationRevoked !== true)
   throw Error('Stop authorization was not confirmed.');
  return {stopped:result.processStopped === true,disconnected:result.exchangeDisconnected === true};
 }));
 return {
  attempted: ids.length,
  revoked: outcomes.filter(outcome => outcome.status === 'fulfilled').length,
  stopped: outcomes.filter(outcome => outcome.status === 'fulfilled' && outcome.value.stopped).length,
  disconnected: outcomes.filter(outcome => outcome.status === 'fulfilled' && outcome.value.disconnected).length,
 };
}

export function describeAgentStop({attempted, revoked, stopped, disconnected}) {
 if (!attempted) return 'No matching connections were found in this app session. No stop was confirmed.';
 if (revoked !== attempted) return `Authorization revoked for ${revoked} of ${attempted} connections. Check native status for the remaining connections.`;
 return 'Trading authorization revoked. ' +
  (stopped === attempted ? 'Worker shutdown confirmed.' : 'Worker shutdown is not yet confirmed. Check native status.') +
  (disconnected === attempted ? ' Exchange disconnected.' : ' Exchange disconnect is not yet confirmed.') +
  ' Submitted orders and transactions are not reversed.';
}
