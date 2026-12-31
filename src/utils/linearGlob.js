/**
 * Whether a whole text fits a glob: "*" stands for any run of characters. Takes at most pattern x text steps, so a
 * pattern out of a scanned project cannot make it hang, as a regular expression with many ".*" can.
 */
export function globMatches(pattern, text) {
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < text.length) {
    if (pattern[i] === '*') { star = i++; mark = j; }
    else if (i < pattern.length && pattern[i] === text[j]) { i++; j++; }
    else if (star !== -1) { i = star + 1; j = ++mark; }
    else return false;
  }
  while (pattern[i] === '*') i++;
  return i === pattern.length;
}
