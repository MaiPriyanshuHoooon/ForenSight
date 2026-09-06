// Installed for the whole test run via the `test` script's --import flag, so it is in place before
// any test file's dynamic import runs.
import { register } from "node:module";
register("./asset-loader.mjs", import.meta.url);
