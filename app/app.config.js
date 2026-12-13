// app.json holds the app's settings; this adds Google sign-in (Drive backup on phones) when its iOS client ID is set,
// because the native plugin needs the URL scheme derived from that ID. See app/.env.example.
module.exports = ({ config }) => {
  const ios = (process.env.EXPO_PUBLIC_GOOGLE_IOS_CLIENT_ID || "").replace(/\.apps\.googleusercontent\.com$/, "");
  const plugins = [...config.plugins];
  if (ios) plugins.push(["@react-native-google-signin/google-signin", { iosUrlScheme: "com.googleusercontent.apps." + ios }]);
  return { ...config, plugins };
};
