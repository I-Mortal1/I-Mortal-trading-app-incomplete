// I_Mortal wire syntax only. No trimming, coercion, case rewriting or authority.
export const isNativeWireId=value=>typeof value==='string'&&value.length===36&&
 /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value);
