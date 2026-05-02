// Content script: extracts image data for blob: URIs, cross-origin images,
// and non-<img> elements (canvas, SVG, background-image)

// Track last right-click position for "Scan QR Code Here"
let lastRightClick = { x: 0, y: 0 };
document.addEventListener("contextmenu", (e) => {
  lastRightClick = { x: e.clientX, y: e.clientY };
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === "extract-image") {
    extractImageAsDataUrl(message.srcUrl)
      .then((dataUrl) => sendResponse({ success: true, dataUrl }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (message.type === "scan-qr-at-click") {
    extractElementAtClick()
      .then((dataUrl) => sendResponse({ success: true, dataUrl }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }
});

// Extract data URL from the element at last right-click position
async function extractElementAtClick() {
  const el = document.elementFromPoint(lastRightClick.x, lastRightClick.y);
  if (!el) throw new Error("No element found at click position");

  // Walk up the DOM to find a suitable element (max 5 levels)
  let target = el;
  for (let i = 0; i < 5; i++) {
    const dataUrl = await tryExtractElement(target);
    if (dataUrl) return dataUrl;
    if (!target.parentElement) break;
    target = target.parentElement;
  }

  // Also search nearby for canvas/img/svg within clicked element's parent
  const parent = el.closest("div, section, article, main") || el.parentElement;
  if (parent) {
    const candidates = parent.querySelectorAll("canvas, img, svg");
    for (const candidate of candidates) {
      const dataUrl = await tryExtractElement(candidate);
      if (dataUrl) return dataUrl;
    }
  }

  throw new Error("No image, canvas, or SVG found at click position");
}

async function tryExtractElement(el) {
  const tag = el.tagName?.toLowerCase();

  // Canvas → direct toDataURL
  if (tag === "canvas") {
    try {
      return el.toDataURL("image/png");
    } catch {
      // tainted canvas, try cloning
      return null;
    }
  }

  // IMG → draw to canvas
  if (tag === "img" && (el.src || el.currentSrc)) {
    try {
      const canvas = document.createElement("canvas");
      canvas.width = el.naturalWidth || el.width;
      canvas.height = el.naturalHeight || el.height;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(el, 0, 0);
      return canvas.toDataURL("image/png");
    } catch {
      // cross-origin, try fetch
      try {
        return await fetchAsDataUrl(el.src || el.currentSrc);
      } catch {
        return null;
      }
    }
  }

  // SVG → serialize to image → draw to canvas
  if (tag === "svg") {
    try {
      return await svgToDataUrl(el);
    } catch {
      return null;
    }
  }

  // Check for background-image
  const bg = getComputedStyle(el).backgroundImage;
  if (bg && bg !== "none") {
    const urlMatch = bg.match(/url\(["']?(.+?)["']?\)/);
    if (urlMatch) {
      try {
        return await fetchAsDataUrl(urlMatch[1]);
      } catch {
        return null;
      }
    }
  }

  return null;
}

function svgToDataUrl(svgEl) {
  return new Promise((resolve, reject) => {
    const clone = svgEl.cloneNode(true);
    // Ensure width/height
    const rect = svgEl.getBoundingClientRect();
    if (!clone.getAttribute("width")) clone.setAttribute("width", rect.width);
    if (!clone.getAttribute("height")) clone.setAttribute("height", rect.height);
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");

    const svgData = new XMLSerializer().serializeToString(clone);
    const svgBlob = new Blob([svgData], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(svgBlob);

    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = img.width || rect.width;
      canvas.height = img.height || rect.height;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(img, 0, 0);
      URL.revokeObjectURL(url);
      resolve(canvas.toDataURL("image/png"));
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error("SVG render failed"));
    };
    img.src = url;
  });
}

async function fetchAsDataUrl(url) {
  const response = await fetch(url);
  const blob = await response.blob();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(blob);
  });
}

async function extractImageAsDataUrl(srcUrl) {
  // Find image element on page
  const images = document.querySelectorAll("img");
  let targetImg = null;

  for (const img of images) {
    if (img.src === srcUrl || img.currentSrc === srcUrl) {
      targetImg = img;
      break;
    }
  }

  if (targetImg) {
    const canvas = document.createElement("canvas");
    canvas.width = targetImg.naturalWidth;
    canvas.height = targetImg.naturalHeight;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(targetImg, 0, 0);
    return canvas.toDataURL("image/png");
  }

  // Fallback: fetch the image
  return fetchAsDataUrl(srcUrl);
}
