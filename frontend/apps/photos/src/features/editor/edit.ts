// The image editor's edits (Ente's ImageEditorOverlay; docs/plans/photos-
// parity.md, gap 12), kept as settings, not applied to a canvas one by one:
// the preview draws them at the screen's size and the saved copy at the
// photo's, from the same settings. Rotation and flips come first, then the
// crop (a rectangle in the turned photo, fractions of its size), and the
// colour filters over what is drawn.

export type Rotation = 0 | 90 | 180 | 270

export interface Crop {
  /** Left, top, width, height: fractions (0..1) of the turned photo. */
  x: number
  y: number
  w: number
  h: number
}

export interface Colours {
  /** Percent, 100 unchanged. */
  brightness: number
  contrast: number
  saturation: number
  /** Percent of the shorter side, 0 none. */
  blur: number
  invert: boolean
}

export interface Edit {
  rotation: Rotation
  flipH: boolean
  flipV: boolean
  crop: Crop
  colours: Colours
}

export const WHOLE: Crop = { x: 0, y: 0, w: 1, h: 1 }
export const PLAIN: Colours = { brightness: 100, contrast: 100, saturation: 100, blur: 0, invert: false }
export const NO_EDIT: Edit = { rotation: 0, flipH: false, flipV: false, crop: WHOLE, colours: PLAIN }

/** The smallest crop side, as a fraction, so a crop never vanishes. */
const MIN_SIDE = 0.05

export function isEdited(edit: Edit): boolean {
  return JSON.stringify(edit) !== JSON.stringify(NO_EDIT)
}

/** The photo's size once turned. */
export function turnedSize(width: number, height: number, rotation: Rotation): { width: number; height: number } {
  return rotation === 90 || rotation === 270 ? { width: height, height: width } : { width, height }
}

/** The saved copy's size: the turned photo's, cropped (whole pixels, at least 1). */
export function outputSize(width: number, height: number, edit: Edit): { width: number; height: number } {
  const turned = turnedSize(width, height, edit.rotation)
  return { width: Math.max(1, Math.round(turned.width * edit.crop.w)), height: Math.max(1, Math.round(turned.height * edit.crop.h)) }
}

/**
 * A quarter turn: the crop turns with the photo, so the same part stays
 * chosen (clockwise, `by` 90; counter-clockwise, 270).
 */
export function rotate(edit: Edit, by: 90 | 270): Edit {
  const c = edit.crop
  const crop = by === 90 ? { x: 1 - c.y - c.h, y: c.x, w: c.h, h: c.w } : { x: c.y, y: 1 - c.x - c.w, w: c.h, h: c.w }
  // The turn is of what is seen; under one mirror the photo itself turns
  // the other way (a mirror then a turn is the opposite turn then the mirror).
  const turn = edit.flipH !== edit.flipV ? 360 - by : by
  return { ...edit, rotation: (((edit.rotation + turn) % 360) as Rotation), crop: round(crop) }
}

/** A mirror: the crop mirrors with it. */
export function flip(edit: Edit, axis: 'h' | 'v'): Edit {
  const c = edit.crop
  return axis === 'h'
    ? { ...edit, flipH: !edit.flipH, crop: round({ ...c, x: 1 - c.x - c.w }) }
    : { ...edit, flipV: !edit.flipV, crop: round({ ...c, y: 1 - c.y - c.h }) }
}

/** The crop held inside the photo and not smaller than the least side. */
export function clampCrop(crop: Crop): Crop {
  const w = Math.min(1, Math.max(MIN_SIDE, crop.w))
  const h = Math.min(1, Math.max(MIN_SIDE, crop.h))
  return round({ x: Math.min(1 - w, Math.max(0, crop.x)), y: Math.min(1 - h, Math.max(0, crop.y)), w, h })
}

/**
 * The largest centred crop of `ratio` (width:height, in pixels) in the turned
 * photo, as Ente's aspect-ratio presets do.
 */
export function cropToRatio(width: number, height: number, ratio: number): Crop {
  const photo = width / height
  return photo > ratio ? round({ x: (1 - ratio / photo) / 2, y: 0, w: ratio / photo, h: 1 }) : round({ x: 0, y: (1 - photo / ratio) / 2, w: 1, h: photo / ratio })
}

/** The canvas filter for the colours; `shorter` is the drawn picture's shorter side in pixels. */
export function filterOf(colours: Colours, shorter: number): string {
  const blur = (colours.blur / 100) * shorter
  return `brightness(${colours.brightness}%) contrast(${colours.contrast}%) saturate(${colours.saturation}%) blur(${blur.toFixed(2)}px) invert(${colours.invert ? 100 : 0}%)`
}

function round(crop: Crop): Crop {
  const r = (n: number) => Math.round(n * 1e6) / 1e6
  return { x: r(crop.x), y: r(crop.y), w: r(crop.w), h: r(crop.h) }
}

/**
 * Draws `image` with `edit` onto `canvas` at `scale` of the photo's size
 * (the preview: what fits the screen; the copy: 1).
 */
export function draw(canvas: HTMLCanvasElement, image: CanvasImageSource & { naturalWidth?: number; naturalHeight?: number; width?: number; height?: number }, size: { width: number; height: number }, edit: Edit, scale: number): void {
  const out = outputSize(size.width, size.height, edit)
  canvas.width = Math.max(1, Math.round(out.width * scale))
  canvas.height = Math.max(1, Math.round(out.height * scale))
  const context = canvas.getContext('2d')
  if (!context) throw new Error('no canvas')
  const turned = turnedSize(size.width, size.height, edit.rotation)
  context.save()
  context.filter = filterOf(edit.colours, Math.min(canvas.width, canvas.height))
  context.scale(scale, scale)
  // The crop's corner at the origin, then the turned photo drawn around it.
  context.translate(-edit.crop.x * turned.width, -edit.crop.y * turned.height)
  context.translate(turned.width / 2, turned.height / 2)
  // Mirrors are of what is seen (after the turn), so they come first here:
  // the canvas applies the last transform to the image first.
  context.scale(edit.flipH ? -1 : 1, edit.flipV ? -1 : 1)
  context.rotate((edit.rotation * Math.PI) / 180)
  context.drawImage(image, -size.width / 2, -size.height / 2, size.width, size.height)
  context.restore()
}

/** `name (edited).ext`, the copy's name; the type follows the original's (JPEG stays JPEG, else PNG). */
export function editedName(name: string, type: string): string {
  const dot = name.lastIndexOf('.')
  const base = dot > 0 ? name.slice(0, dot) : name
  return `${base} (edited).${type === 'image/jpeg' ? 'jpg' : 'png'}`
}
