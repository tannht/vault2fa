// Deployment settings, inlined at build time from EXPO_PUBLIC_* variables (app/.env or the deploy script).
// Empty = the matching feature is hidden, as in the old web app's config.js.
export default {
  googleClientId: process.env.EXPO_PUBLIC_GOOGLE_CLIENT_ID || "", // OAuth "Web application" client; Drive backup on web only for now
  syncUrl: process.env.EXPO_PUBLIC_SYNC_URL || "", // your sync server (Cloudflare Worker or `bun start`)
};
