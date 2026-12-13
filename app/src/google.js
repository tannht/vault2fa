// Phones: Google Drive backup is not offered yet (it needs separate iOS/Android OAuth clients and a native sign-in).
export const driveAvailable = false;
export const forgetGoogle = () => {};
export async function googleToken() {
  throw new Error("Google Drive backup is not available in the phone app yet");
}
