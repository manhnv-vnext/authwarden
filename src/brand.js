/**
 * The AuthWarden mark and its palette. The files in assets/ are made from this one by
 * `npm run brand`, and the HTML report draws the mark from here, so change it only in this file.
 *
 * The mark is an A drawn as a gate. Its crossbar is the check on who is calling: it runs past both sides
 * to bar the way. Without it the gate stands open, which is the bug AuthWarden looks for.
 * docs/brand.md says how to use it.
 */

export const COLOURS = {
  cobalt: '#2346D8', // the tile
  signal: '#FFC933', // the bar
  paper: '#FFFFFF', // the gate, and the name on a dark background
  ink: '#141B34', // the name on a light background, and dark surfaces
  mist: '#A9B4D6', // secondary text on ink
  sky: '#91A7FF', // cobalt for text on ink
  // The route states, readable on a white page and on a dark one
  protected: '#1F9D61',
  unprotected: '#E5484D',
  unknown: '#C58A0B'
};

// Both in a 64 x 64 square, with strokes of 8
export const GATE = 'M18.5 53V27a13.5 13.5 0 0 1 27 0V53';
export const BAR = 'M8 37.5H56';

/** The mark on its tile: the content of an <svg viewBox="0 0 64 64">. */
export const MARK = `<rect width="64" height="64" rx="14" fill="${COLOURS.cobalt}"/>` +
  `<path d="${GATE}" fill="none" stroke="${COLOURS.paper}" stroke-width="8"/>` +
  `<path d="${BAR}" fill="none" stroke="${COLOURS.signal}" stroke-width="8"/>`;
