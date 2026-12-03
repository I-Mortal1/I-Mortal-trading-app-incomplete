// I_Mortal pure release-tool syntax preservation; no authority or product I/O.
import {parse,version} from 'acorn';
const metadata=new Set(['platform','arch','getuid']);
export function normalizeReceiverMetadataSyntax(source){
 if(version!=='8.15.0'||typeof source!=='string')throw Error('REVIEWED_METADATA_SYNTAX_REQUIRED');
 const stack=[parse(source,{ecmaVersion:'latest',sourceType:'module'})],edits=[];
 while(stack.length){
  const node=stack.pop();if(!node||typeof node!=='object')continue;
  if(node.type==='MemberExpression'&&node.object.type==='Identifier'&&node.object.name==='process'
    &&node.computed&&node.property.type==='Literal'&&metadata.has(node.property.value))
   edits.push({start:node.start,end:node.end,text:'process.'+node.property.value});
  for(const value of Object.values(node)){if(Array.isArray(value))stack.push(...value);else if(value&&typeof value==='object')stack.push(value);}
 }
 for(const edit of edits.sort((a,b)=>b.start-a.start))source=source.slice(0,edit.start)+edit.text+source.slice(edit.end);
 return source;
}
