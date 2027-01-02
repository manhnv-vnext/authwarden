import fs from 'fs';
import path from 'path';

const LISTS = ['ignorePaths', 'ignoreRules', 'authIdentifiers', 'allowSecrets'];

/** A config file must be a JSON object; anything else (null, array, string) is treated as empty. Its lists hold texts. */
function asConfig(value, from) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  for (const key of LISTS) {
    if (value[key] === undefined || value[key] === null) continue;
    const list = Array.isArray(value[key]) ? value[key] : [value[key]];
    if (!Array.isArray(value[key]) || list.some(v => typeof v !== 'string')) console.warn(`[AuthWarden] Warning: "${key}" in ${from} has to be a list of texts.`);
    value[key] = list.filter(v => typeof v === 'string');
  }
  return value;
}

/** The parser quotes the file, which may be a link to something that nobody should read in a log. */
export const jsonError = (err) => err instanceof SyntaxError ? 'it is not valid JSON' : err.message;

const read = (file) => ({ config: asConfig(JSON.parse(fs.readFileSync(file, 'utf8')), file), configPath: file });

/** Whether a path leads, through all links, to a place in one of the directories. */
export function isInside(file, ...dirs) {
  const real = fs.realpathSync(file);
  return dirs.some(dir => {
    const rel = path.relative(fs.realpathSync(dir), real);
    return rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel);
  });
}

/**
 * Loads project-level AuthWarden configuration file.
 * Searches for .authwardenrc.json or authwarden.config.json in the directory, then where the command was started.
 */
export function loadConfig(targetDir = '.', { otherwise = process.cwd() } = {}) {
  const resolved = path.resolve(targetDir);
  if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
    try {
      return read(resolved);
    } catch (err) {
      console.warn(`[AuthWarden] Warning: Failed to parse config file at ${resolved}: ${jsonError(err)}`);
      return { config: {}, configPath: null };
    }
  }

  for (const dir of new Set([resolved, path.resolve(otherwise)])) {
    for (const name of ['.authwardenrc.json', 'authwarden.config.json']) {
      const fullPath = path.join(dir, name);
      if (!fs.existsSync(fullPath)) continue;
      try {
        if (isInside(fullPath, resolved, otherwise)) return read(fullPath);
        console.warn(`[AuthWarden] Warning: ${fullPath} is a link to a file outside the project and was not read.`);
      } catch (err) {
        console.warn(`[AuthWarden] Warning: Failed to parse config file at ${fullPath}: ${jsonError(err)}`);
      }
    }
  }

  return { config: {}, configPath: null };
}
