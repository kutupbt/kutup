/**
 * Copy as PNG (Ente's viewer): the photo as it is drawn, put on the
 * clipboard as `image/png` (the one image type every browser's clipboard
 * takes). The image is this page's own (a blob URL), so the canvas reads it.
 */
export async function copyAsPng(image: HTMLImageElement): Promise<void> {
  if (!image.complete || !image.naturalWidth) throw new Error('not drawn yet')
  const canvas = document.createElement('canvas')
  canvas.width = image.naturalWidth
  canvas.height = image.naturalHeight
  const context = canvas.getContext('2d')
  if (!context) throw new Error('no canvas')
  context.drawImage(image, 0, 0)
  // The promise goes in the item itself, so Safari keeps the user's gesture.
  const png = new Promise<Blob>((resolve, reject) => canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error('no PNG'))), 'image/png'))
  await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })])
}

/** Whether this browser can put an image on the clipboard. */
export function canCopyImages(): boolean {
  return typeof ClipboardItem !== 'undefined' && typeof navigator.clipboard?.write === 'function'
}
