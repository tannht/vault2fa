// Default Metro config: the library (core/) and the strings live inside app/ now.
const { getDefaultConfig } = require("expo/metro-config");

module.exports = getDefaultConfig(__dirname);
