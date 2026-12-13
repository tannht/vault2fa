// Optional Google Tag Manager: loads only when the deploy sets GTM_ID (see app/.env.example). Off in this repo.
import config from "./config.js";

if (config.gtmId) {
  window.dataLayer = window.dataLayer || [];
  window.dataLayer.push({ "gtm.start": Date.now(), event: "gtm.js" });
  const s = document.createElement("script");
  s.async = true;
  s.src = `https://www.googletagmanager.com/gtm.js?id=${encodeURIComponent(config.gtmId)}`;
  document.head.append(s);
  // the privacy policy states which applies
  document.querySelectorAll("[data-needs-gtm]").forEach((el) => (el.hidden = false));
  document.querySelectorAll("[data-no-gtm]").forEach((el) => (el.hidden = true));
}
