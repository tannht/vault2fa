// Deployment settings, inlined at build time from EXPO_PUBLIC_* variables (app/.env or the deploy script).
export default {
  googleClientId: process.env.EXPO_PUBLIC_GOOGLE_CLIENT_ID || "", // OAuth "Web application" client; empty = Drive backup hidden
};
