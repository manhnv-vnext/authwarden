import fs from 'fs';
import path from 'path';

/**
 * Enterprise Baseline Engine
 * Enables suppressing known historical issues so CI only fails on newly introduced vulnerabilities.
 */

export function generateFingerprint(finding) {
  const normFile = (finding.file || '').replace(/\\/g, '/');
  const snippet = (finding.snippet || '').trim().replace(/\s+/g, ' ');
  return `${finding.ruleId}:${normFile}:${snippet}`;
}

export function saveBaseline(filePath, findings, stats = {}) {
  const fullPath = path.resolve(filePath);
  const baselineData = {
    version: '1.2.0',
    createdAt: new Date().toISOString(),
    stats: {
      totalHistoricalFindings: findings.length,
      filesScanned: stats.filesScanned || 0
    },
    findings: findings.map(f => ({
      ruleId: f.ruleId,
      severity: f.severity,
      title: f.title,
      file: f.file,
      line: f.line,
      snippet: f.snippet,
      fingerprint: generateFingerprint(f)
    }))
  };

  fs.writeFileSync(fullPath, JSON.stringify(baselineData, null, 2), 'utf8');
  return fullPath;
}

export function loadBaseline(filePath) {
  const fullPath = path.resolve(filePath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Baseline file not found: ${filePath}`);
  }

  const raw = fs.readFileSync(fullPath, 'utf8');
  const data = JSON.parse(raw);
  const fingerprints = new Set();
  // How many times each fingerprint was recorded: identical lines in one file share a fingerprint
  const counts = new Map();

  if (Array.isArray(data.findings)) {
    for (const f of data.findings) {
      const fp = f.fingerprint || generateFingerprint(f);
      fingerprints.add(fp);
      counts.set(fp, (counts.get(fp) || 0) + 1);
    }
  }

  return {
    fingerprints,
    counts,
    metadata: data
  };
}

export function applyBaseline(findings, baselinePath) {
  const { counts, metadata } = loadBaseline(baselinePath);

  const newFindings = [];
  let suppressedCount = 0;
  const remaining = new Map(counts);

  // Each baseline entry absorbs one finding, so a new copy of a baselined line is still reported
  for (const finding of findings) {
    const fp = generateFingerprint(finding);
    const left = remaining.get(fp) || 0;
    if (left > 0) {
      remaining.set(fp, left - 1);
      suppressedCount++;
    } else {
      newFindings.push(finding);
    }
  }

  return {
    newFindings,
    suppressedCount,
    baselineMetadata: metadata
  };
}
