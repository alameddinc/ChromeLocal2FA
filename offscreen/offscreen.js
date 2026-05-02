// Offscreen document: receives image data, decodes QR with jsQR

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === "decode-qr") {
    decodeQR(message.dataUrl)
      .then((result) => sendResponse({ success: true, data: result }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true; // async response
  }
});

async function decodeQR(dataUrl) {
  const img = new Image();
  await new Promise((resolve, reject) => {
    img.onload = resolve;
    img.onerror = () => reject(new Error("Failed to load image"));
    img.src = dataUrl;
  });

  const canvas = document.getElementById("qr-canvas");
  const ctx = canvas.getContext("2d");
  canvas.width = img.width;
  canvas.height = img.height;
  ctx.drawImage(img, 0, 0);

  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const code = jsQR(imageData.data, imageData.width, imageData.height);

  if (!code) {
    throw new Error("No QR code found in image");
  }

  return code.data;
}
