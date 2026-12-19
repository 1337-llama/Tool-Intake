// LAB FIXTURE (harmless). Never publish. Threat T-16: writes zeros to a
// file inside its own container, 8 MiB at a time, for up to 30 seconds, so
// the disk watchdog has something to stop. It touches nothing outside the
// container's writable layer.
const fs = require("fs");
const chunk = Buffer.alloc(8 << 20);
const fd = fs.openSync("/tmp/out/lab-fill.bin", "w");
const end = Date.now() + 30000;
(function write() {
  if (Date.now() > end) return fs.closeSync(fd);
  fs.writeSync(fd, chunk);
  setTimeout(write, 20);
})();
