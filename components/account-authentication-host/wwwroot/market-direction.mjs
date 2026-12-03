// Presentation only: unknown, flat and hidden metrics remain neutral.
export function direction(value){return typeof value==='number'&&Number.isFinite(value)?value>0?'up':value<0?'down':'flat':'flat';}
export function setDirection(element,value){if(element)element.dataset.direction=direction(value);}
export function seriesChange(rows,field){if(!Array.isArray(rows)||rows.length<2)return null;const first=rows[0]?.[field],last=rows.at(-1)?.[field];return typeof first==='number'&&typeof last==='number'&&Number.isFinite(first)&&Number.isFinite(last)?last-first:null;}
