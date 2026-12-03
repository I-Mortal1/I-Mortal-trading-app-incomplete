// Copy only the exact address supplied by the current account or selected token.
export function bindAddressCopy(button,status,getAddress){
 let revision=0;
 button.addEventListener('click',async()=>{
  const address=getAddress();if(!address)return;const current=++revision;
  try{await navigator.clipboard.writeText(address);if(current===revision&&getAddress()===address)status.textContent='Address copied.';}
  catch{if(current===revision&&getAddress()===address)status.textContent='Copy unavailable. Select the address to copy it manually.';}
 });
 return ()=>{revision++;status.textContent='';};
}

export function shortAddress(address){return address.length>14?address.slice(0,6)+'.......'+address.slice(-4):address;}
