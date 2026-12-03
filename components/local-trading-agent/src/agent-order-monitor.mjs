// Poll only server-recorded I-Mortal order identities. Never places orders,
// transfers money, authorizes fees or treats an event as completion proof.
export class AgentOrderMonitor {
 #scan;#timer=null;#closed=false;#running=false;#delay;#schedule;#cancel;
 constructor({scan,intervalMs=5000,schedule=setTimeout,cancel=clearTimeout}){
  if(typeof scan!=='function'||!Number.isSafeInteger(intervalMs)||intervalMs<1000||intervalMs>60000||typeof schedule!=='function'||typeof cancel!=='function')throw Error('AGENT_ORDER_MONITOR_CONFIGURATION_REQUIRED');
  this.#scan=scan;this.#delay=intervalMs;this.#schedule=schedule;this.#cancel=cancel;
 }
 start(){if(this.#closed||this.#timer!==null||this.#running)return;this.#timer=this.#schedule(()=>{this.#timer=null;void this.poll();},this.#delay);this.#timer?.unref?.();}
 async poll(){
  if(this.#closed||this.#running)return;
  this.#running=true;
  try{await this.#scan();}catch{/* No raw provider/session diagnostics or writes. Retry reads only. */}
  finally{this.#running=false;if(!this.#closed)this.start();}
 }
 close(){this.#closed=true;if(this.#timer!==null)this.#cancel(this.#timer);this.#timer=null;}
}
