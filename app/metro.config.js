// Let Metro bundle the shared code that lives outside app/: web/core (the vault2fa library) and web/i18n.js.
const path = require("path");
const { getDefaultConfig } = require("expo/metro-config");

const config = getDefaultConfig(__dirname);
config.watchFolders = [path.resolve(__dirname, "../web")];
module.exports = config;
