// Pure photo order for the lightbox: cards in their shown order, each card's photos together, so next/previous never leaves the filtered list.
/** The photos of one card: its strip, or its cover alone when it has no strip. */
export const photosOf = (card) => (card.strip?.length ? card.strip : [{ F: card.x, file: card.file || "", path: card.x?.path || "" }]);
/** Flat list of { card, pi, pic } across `cards`. */
export const flatPhotos = (cards) => cards.flatMap((card) => photosOf(card).map((pic, pi) => ({ card, pi, pic })));
/** Index of photo `pi` of the card at `ci`, or 0. */
export const indexOfPhoto = (flat, card, pi) => Math.max(0, flat.findIndex((z) => z.card === card && z.pi === pi));
/** Next index in direction dir (+1/-1), or the same index at either end (no wrap). */
export const stepIndex = (n, i, dir) => Math.min(n - 1, Math.max(0, i + dir));
/** Which photo of a card is its cover picture. */
export const coverIndex = (card) => Math.max(0, photosOf(card).findIndex((e) => e.F.ThumbnailFile && e.F.ThumbnailFile === card.x?.ThumbnailFile));
