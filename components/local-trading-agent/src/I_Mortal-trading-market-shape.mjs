// I_Mortal public market syntax only; not venue support or authorization.
export const validTradingMarket=value=>typeof value==='string'&&!/\s/.test(value)&&/^[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}\/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}$/.test(value)&&value.split('/')[0]!==value.split('/')[1];
