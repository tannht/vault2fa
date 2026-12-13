// Deployment settings, inlined at build time from EXPO_PUBLIC_* variables (app/.env.local, or the deploy script).
export default {
  // OAuth client of type "Web application": Google Drive backup on the website (and the web client ID on Android).
  googleClientId: process.env.EXPO_PUBLIC_GOOGLE_CLIENT_ID || "",
  // OAuth client of type "iOS" (bundle ID vn.io.vault2fa): Google Drive backup in the iPhone app.
  googleIosClientId: process.env.EXPO_PUBLIC_GOOGLE_IOS_CLIENT_ID || "",
};
