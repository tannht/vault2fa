// The web keeps "Require password" as before: the vault is sealed with the password (WebCrypto makes that fast).
export const supported = false;
export const isOn = async () => false;
export const setPassword = async () => {};
export const turnOff = async () => {};
export const check = async () => true;
