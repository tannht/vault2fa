import "./src/polyfills"; // must stay first: web/core needs crypto.subtle when it loads
import { registerRootComponent } from "expo";
import App from "./App";

registerRootComponent(App);
