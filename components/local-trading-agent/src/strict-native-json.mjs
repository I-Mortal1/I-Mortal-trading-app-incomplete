// I_Mortal bounded native JSON: duplicate names must not change authority.
export function parseStrictNativeJson(text){
 const value=JSON.parse(text); // Validate the grammar before token traversal.
 const tokens=text.match(/"(?:\\[\s\S]|[^"\\])*"|[{}\[\]:,]|true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g)??[];
 let at=0;
 function visit(depth){
  if(depth>64)throw Error('INVALID_NATIVE_REQUEST');
  const token=tokens[at++];
  if(token==='{'){
   const names=new Set();
   if(tokens[at]==='}'){at++;return;}
   for(;;){
    const name=JSON.parse(tokens[at++]);
    if(names.has(name))throw Error('INVALID_NATIVE_REQUEST');
    names.add(name);at++;visit(depth+1);
    if(tokens[at++]==='}')return;
   }
  }
  if(token==='['){
   if(tokens[at]===']'){at++;return;}
   for(;;){visit(depth+1);if(tokens[at++]===']')return;}
  }
  if(token&&/^-?\d/.test(token)&&!Number.isFinite(Number(token)))throw Error('INVALID_NATIVE_REQUEST');
 }
 visit(0);
 if(at!==tokens.length)throw Error('INVALID_NATIVE_REQUEST');
 return value;
}
