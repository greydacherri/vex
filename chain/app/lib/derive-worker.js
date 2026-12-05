// Module worker: derives the full key tree off the main thread so the page stays responsive.
import { deriveKey } from './wots.js';

self.onmessage = (ev) => {
  const { seed } = ev.data; // Uint8Array(32)
  try {
    let last = 0;
    const key = deriveKey(seed, (done, total) => {
      if (done === total || done - last >= 16) { last = done; self.postMessage({ progress: done / total }); }
    });
    self.postMessage({ key: { pubSeed: key.pubSeed, root: key.root, leafPks: key.leafPks } });
  } catch (e) {
    self.postMessage({ error: String(e && e.message ? e.message : e) });
  }
};
