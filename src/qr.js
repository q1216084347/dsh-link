// 二维码生成：优先用 npm 包 qrcode；未安装时降级为 null（不影响网关主功能）。

let qrcode = null;
try {
  qrcode = await import('qrcode');
} catch {
  qrcode = null;
}

export async function qrDataUrl(text) {
  if (!text || !qrcode) return null;
  try {
    return await qrcode.toDataURL(text, {
      width: 256,
      margin: 2,
      color: { dark: '#111827', light: '#ffffff' },
      errorCorrectionLevel: 'M',
    });
  } catch {
    return null;
  }
}
