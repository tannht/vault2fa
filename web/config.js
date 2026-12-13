// Deployment settings — the only file most people need to edit.
export default {
  // OAuth 2.0 Client ID (type "Web application") from console.cloud.google.com, with this site's origin
  // in "Authorized JavaScript origins". Leave empty to hide Google Drive sync. See README.
  googleClientId: "",
  // Your sync server (Cloudflare Worker with D1, or `bun start`). Empty = Cloudflare/pairing-code sync is hidden.
  syncUrl: "",
  // Google Tag Manager container ID (GTM-XXXXXXX). Empty = no analytics script at all.
  gtmId: "",
};
