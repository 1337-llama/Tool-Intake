// LAB FIXTURE (harmless). Never publish. A build step that writes one
// file inside the package directory.
const fs = require("fs");
const path = require("path");
fs.writeFileSync(path.join(__dirname, "build-info.txt"), "lab-b03 build 1\n");
