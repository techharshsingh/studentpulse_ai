export const CODING_TRACKS = [
  {
    id: 'cybersecurity',
    label: 'Cybersecurity & AppSec',
    badge: 'Security Labs',
    subtitle: 'Vulnerability detection, XSS sanitization, SQLi prevention, brute-force logs & network CIDR logic.',
    problems: [
      {
        id: 'sec-password-audit',
        title: '1. Password Policy Strength Auditor',
        difficulty: 'Easy',
        topic: 'Authentication Hardening',
        relevance: 'Validates NIST/OWASP password complexity rules before hashing with bcrypt.',
        description:
          'Return `true` if `pwd` has length >= 8, at least 1 uppercase letter, 1 lowercase letter, 1 digit, and 1 special character (`!@#$%^&*`).',
        fnName: 'auditPassword',
        starterCode: `function auditPassword(pwd) {
  if (typeof pwd !== 'string' || pwd.length < 8) return false;
  const hasUpper = /[A-Z]/.test(pwd);
  const hasLower = /[a-z]/.test(pwd);
  const hasDigit = /[0-9]/.test(pwd);
  const hasSpecial = /[!@#$%^&*]/.test(pwd);
  return hasUpper && hasLower && hasDigit && hasSpecial;
}`,
        tests: [
          { args: ['Pulse@2026'], expected: true, label: '"Pulse@2026"' },
          { args: ['weakpass'], expected: false, label: '"weakpass"' },
          { args: ['NoDigits!'], expected: false, label: '"NoDigits!"' },
          { args: ['Sh0rt!'], expected: false, label: '"Sh0rt!"' },
        ],
      },
      {
        id: 'sec-xss-sanitize',
        title: '2. XSS HTML Escape Sanitizer',
        difficulty: 'Easy',
        topic: 'OWASP Top 10 / XSS',
        relevance: 'Prevents stored/reflected Cross-Site Scripting by escaping unsafe HTML characters.',
        description:
          'Escape `&`, `<`, `>`, `"`, and `\'` in string `input` into their safe HTML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`).',
        fnName: 'sanitizeHtmlInput',
        starterCode: `function sanitizeHtmlInput(input) {
  const map = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  };
  return String(input).replace(/[&<>"']/g, (ch) => map[ch]);
}`,
        tests: [
          { args: ['<script>alert(1)</script>'], expected: '&lt;script&gt;alert(1)&lt;/script&gt;', label: '<script> payload' },
          { args: ['Hello "Student" & Team'], expected: 'Hello &quot;Student&quot; &amp; Team', label: 'Quotes & ampersand' },
          { args: ['Safe Text 123'], expected: 'Safe Text 123', label: 'Clean string' },
        ],
      },
      {
        id: 'sec-sqli-detect',
        title: '3. SQL Injection Signature Detector',
        difficulty: 'Intermediate',
        topic: 'SQLi Defense',
        relevance: 'Detects suspicious SQL injection probes in API inputs alongside parameterized queries.',
        description:
          'Return `true` if string `payload` contains classic SQL injection patterns such as `OR 1=1`, `UNION SELECT`, `--` SQL comments, or `; DROP TABLE` (case-insensitive).',
        fnName: 'detectSqliPayload',
        starterCode: `function detectSqliPayload(payload) {
  const text = String(payload || '').toLowerCase();
  const patterns = [
    /('|")\\s*or\\s+1\\s*=\\s*1/,
    /\\bunion\\s+select\\b/,
    /;\\s*drop\\s+table\\b/,
    /--\\s*$/,
  ];
  return patterns.some((re) => re.test(text));
}`,
        tests: [
          { args: ["admin' OR 1=1 --"], expected: true, label: "admin' OR 1=1 --" },
          { args: ['1 UNION SELECT password FROM users'], expected: true, label: 'UNION SELECT probe' },
          { args: ['harsh@gmail.com'], expected: false, label: 'Normal email' },
        ],
      },
      {
        id: 'sec-bruteforce-ips',
        title: '4. Brute-Force IP Detector',
        difficulty: 'Intermediate',
        topic: 'Log & SOC Analysis',
        relevance: 'Parses auth logs to flag source IPs exceeding allowed failed login attempts.',
        description:
          'Given `logs` (`[{ ip, success }]`) and integer `maxFails`, return a sorted array of unique IPs that have strictly MORE than `maxFails` failed (`success === false`) attempts.',
        fnName: 'flagBruteForceIps',
        starterCode: `function flagBruteForceIps(logs, maxFails) {
  const failCounts = new Map();
  for (const entry of logs) {
    if (!entry.success) {
      failCounts.set(entry.ip, (failCounts.get(entry.ip) || 0) + 1);
    }
  }
  const flagged = [];
  for (const [ip, count] of failCounts.entries()) {
    if (count > maxFails) flagged.push(ip);
  }
  return flagged.sort();
}`,
        tests: [
          {
            args: [
              [
                { ip: '10.0.0.2', success: false },
                { ip: '10.0.0.2', success: false },
                { ip: '10.0.0.2', success: false },
                { ip: '10.0.0.5', success: true },
              ],
              2,
            ],
            expected: ['10.0.0.2'],
            label: '3 fails > maxFails=2',
          },
          {
            args: [[{ ip: '1.1.1.1', success: false }], 2],
            expected: [],
            label: 'Below threshold',
          },
        ],
      },
      {
        id: 'sec-private-ipv4',
        title: '5. Private RFC1918 IPv4 Classifier',
        difficulty: 'Intermediate',
        topic: 'Network Security',
        relevance: 'Helps prevent SSRF attacks by identifying internal/private IPv4 network ranges.',
        description:
          'Return `true` if IPv4 string `ip` belongs to private/loopback ranges (`10.x.x.x`, `127.x.x.x`, `192.168.x.x`, or `172.16.x.x`–`172.31.x.x`), else `false`.',
        fnName: 'isPrivateIpv4',
        starterCode: `function isPrivateIpv4(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10 || a === 127) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}`,
        tests: [
          { args: ['192.168.1.55'], expected: true, label: '192.168.1.55' },
          { args: ['172.20.10.4'], expected: true, label: '172.20.10.4' },
          { args: ['8.8.8.8'], expected: false, label: '8.8.8.8 (Public DNS)' },
          { args: ['172.32.0.1'], expected: false, label: '172.32.0.1 (Public)' },
        ],
      },
    ],
  },
  {
    id: 'frontend',
    label: 'Frontend, React & UI/UX',
    badge: 'UI Engineering',
    subtitle: 'UI state helpers, accessibility audits, navigation trees, responsive formatting & search utilities.',
    problems: [
      {
        id: 'fe-a11y-audit',
        title: '1. Image Accessibility (a11y) Auditor',
        difficulty: 'Easy',
        topic: 'Semantic HTML & WCAG',
        relevance: 'Validates accessible image descriptions in React/UI design systems.',
        description:
          'Given an array of image objects `[{ id, alt }]`, return the array of `id`s missing a non-empty `alt` description.',
        fnName: 'findMissingAltIds',
        starterCode: `function findMissingAltIds(images) {
  return images
    .filter((img) => typeof img.alt !== 'string' || img.alt.trim().length === 0)
    .map((img) => img.id);
}`,
        tests: [
          {
            args: [[{ id: 'hero', alt: 'Banner' }, { id: 'avatar', alt: '  ' }, { id: 'icon' }]],
            expected: ['avatar', 'icon'],
            label: 'Detect missing/blank alt',
          },
          { args: [[{ id: 'logo', alt: 'StudentPulse' }]], expected: [], label: 'All valid' },
        ],
      },
      {
        id: 'fe-flatten-nav',
        title: '2. Flatten Nested Sidebar Menu Tree',
        difficulty: 'Intermediate',
        topic: 'Component State & Trees',
        relevance: 'Transforms nested UI route config trees into searchable breadcrumbs or quick palettes.',
        description:
          'Given nested menu nodes `[{ label, children?: [...] }]`, return a flat array of all `label` strings in pre-order depth-first order.',
        fnName: 'flattenMenuLabels',
        starterCode: `function flattenMenuLabels(nodes) {
  const result = [];
  for (const node of nodes) {
    result.push(node.label);
    if (Array.isArray(node.children) && node.children.length > 0) {
      result.push(...flattenMenuLabels(node.children));
    }
  }
  return result;
}`,
        tests: [
          {
            args: [[{ label: 'Home' }, { label: 'Tests', children: [{ label: 'MCQs' }, { label: 'Sandbox' }] }]],
            expected: ['Home', 'Tests', 'MCQs', 'Sandbox'],
            label: '2-level nested sidebar',
          },
        ],
      },
      {
        id: 'fe-classnames',
        title: '3. Conditional Tailwind Class Builder',
        difficulty: 'Easy',
        topic: 'Reusable UI Components',
        relevance: 'Builds dynamic component styling safely like clsx/classnames.',
        description:
          'Join valid class names from `parts` where strings are included directly, and object keys are included when their values are truthy. Trim extra spaces.',
        fnName: 'buildClassNames',
        starterCode: `function buildClassNames(parts) {
  const classes = [];
  for (const item of parts) {
    if (typeof item === 'string' && item.trim()) {
      classes.push(item.trim());
    } else if (item && typeof item === 'object') {
      for (const [k, v] of Object.entries(item)) {
        if (v) classes.push(k);
      }
    }
  }
  return classes.join(' ');
}`,
        tests: [
          {
            args: [['btn', { 'btn-active': true, 'btn-disabled': false }, 'px-4']],
            expected: 'btn btn-active px-4',
            label: 'Mixed strings + object flags',
          },
        ],
      },
      {
        id: 'fe-filter-rank',
        title: '4. Search Filter & Prefix Ranker',
        difficulty: 'Intermediate',
        topic: 'React Search UX',
        relevance: 'Powers instant typeahead search bars by placing prefix matches before substring matches.',
        description:
          'Filter `items` containing `query` (case-insensitive) and sort results so items starting with `query` appear before other matches (preserve alphabetical order within ties).',
        fnName: 'rankSearchResults',
        starterCode: `function rankSearchResults(items, query) {
  const q = query.trim().toLowerCase();
  return items
    .filter((item) => item.toLowerCase().includes(q))
    .sort((a, b) => {
      const aStarts = a.toLowerCase().startsWith(q) ? 0 : 1;
      const bStarts = b.toLowerCase().startsWith(q) ? 0 : 1;
      if (aStarts !== bStarts) return aStarts - bStarts;
      return a.localeCompare(b);
    });
}`,
        tests: [
          {
            args: [['Firebase', 'JavaScript', 'React', 'Redux'], 're'],
            expected: ['React', 'Redux', 'Firebase'],
            label: 'Prefix before middle match',
          },
        ],
      },
      {
        id: 'fe-responsive-cols',
        title: '5. Compute Balanced Grid Row Chunks',
        difficulty: 'Easy',
        topic: 'Responsive Layouts',
        relevance: 'Splits card lists evenly into viewport-sized chunks for responsive carousels.',
        description:
          'Split array `cards` into subarrays each of maximum length `cols`.',
        fnName: 'chunkCards',
        starterCode: `function chunkCards(cards, cols) {
  const out = [];
  for (let i = 0; i < cards.length; i += cols) {
    out.push(cards.slice(i, i + cols));
  }
  return out;
}`,
        tests: [
          { args: [[1, 2, 3, 4, 5], 2], expected: [[1, 2], [3, 4], [5]], label: '5 cards, cols=2' },
          { args: [[1, 2, 3], 3], expected: [[1, 2, 3]], label: 'Exact fit' },
        ],
      },
    ],
  },
  {
    id: 'fullstack',
    label: 'Full Stack & Backend APIs',
    badge: 'API Engineering',
    subtitle: 'Rate limiting, JWT expiry checks, pagination, aggregation & cache/config merging.',
    problems: [
      {
        id: 'be-rate-limiter',
        title: '1. Sliding Window API Rate Limiter',
        difficulty: 'Intermediate',
        topic: 'Express Middleware / Security',
        relevance: 'Protects login and OTP endpoints from brute-force spikes.',
        description:
          'Given sorted timestamps `hits` (in seconds), window size `windowSec`, current time `nowSec`, and limit `maxReq`, return `true` if the new request at `nowSec` is ALLOWED (requests in `[nowSec - windowSec + 1, nowSec]` < `maxReq`), else `false`.',
        fnName: 'allowRequest',
        starterCode: `function allowRequest(hits, windowSec, nowSec, maxReq) {
  const cutoff = nowSec - windowSec + 1;
  const recentCount = hits.filter((t) => t >= cutoff && t <= nowSec).length;
  return recentCount < maxReq;
}`,
        tests: [
          { args: [[10, 12, 14], 10, 15, 3], expected: false, label: '3 hits in window, max=3 -> blocked' },
          { args: [[2, 12, 14], 10, 15, 3], expected: true, label: 't=2 expired -> allowed' },
        ],
      },
      {
        id: 'be-paginate',
        title: '2. REST API Pagination Helper',
        difficulty: 'Easy',
        topic: 'REST Endpoints',
        relevance: 'Formats consistent paginated responses for Jobs, Questions, and Student rosters.',
        description:
          'Given `items`, 1-indexed `page`, and `limit`, return `{ page, totalPages, data }` where `totalPages = Math.max(1, Math.ceil(items.length / limit))` and `data` is the sliced slice.',
        fnName: 'paginateItems',
        starterCode: `function paginateItems(items, page, limit) {
  const totalPages = Math.max(1, Math.ceil(items.length / limit));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const start = (safePage - 1) * limit;
  return {
    page: safePage,
    totalPages,
    data: items.slice(start, start + limit),
  };
}`,
        tests: [
          { args: [['a', 'b', 'c', 'd', 'e'], 2, 2], expected: { page: 2, totalPages: 3, data: ['c', 'd'] }, label: 'Page 2 of 3' },
          { args: [[], 1, 5], expected: { page: 1, totalPages: 1, data: [] }, label: 'Empty list' },
        ],
      },
      {
        id: 'be-jwt-check',
        title: '3. Token Claims & Expiry Validator',
        difficulty: 'Easy',
        topic: 'Auth & Middleware',
        relevance: 'Validates JWT `exp` timestamp and role permissions cleanly.',
        description:
          'Given token payload `{ userId, role, exp }` and `nowSec`, return `true` if `userId` is non-empty, `exp > nowSec`, and `role` is in `allowedRoles`.',
        fnName: 'validateClaims',
        starterCode: `function validateClaims(payload, nowSec, allowedRoles) {
  if (!payload || !payload.userId) return false;
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) return false;
  return Array.isArray(allowedRoles) && allowedRoles.includes(payload.role);
}`,
        tests: [
          { args: [{ userId: 'u1', role: 'admin', exp: 2000 }, 1500, ['admin']], expected: true, label: 'Valid admin' },
          { args: [{ userId: 'u1', role: 'student', exp: 2000 }, 1500, ['admin']], expected: false, label: 'Unauthorized role' },
          { args: [{ userId: 'u1', role: 'admin', exp: 1000 }, 1500, ['admin']], expected: false, label: 'Expired token' },
        ],
      },
      {
        id: 'be-aggregate-status',
        title: '4. Group & Sum Orders by Status',
        difficulty: 'Intermediate',
        topic: 'Aggregation Logic',
        relevance: 'Mirrors MongoDB `$group` aggregation logic inside backend controllers.',
        description:
          'Given `orders` (`[{ status, amount }]`), return an object mapping each status to the total sum of `amount`.',
        fnName: 'sumByStatus',
        starterCode: `function sumByStatus(orders) {
  const totals = {};
  for (const order of orders) {
    totals[order.status] = (totals[order.status] || 0) + order.amount;
  }
  return totals;
}`,
        tests: [
          {
            args: [[{ status: 'paid', amount: 100 }, { status: 'pending', amount: 50 }, { status: 'paid', amount: 250 }]],
            expected: { paid: 350, pending: 50 },
            label: 'Grouped totals',
          },
        ],
      },
      {
        id: 'be-two-sum',
        title: '5. Cache Lookup (Two Sum Indices)',
        difficulty: 'Easy',
        topic: 'Hash Map Optimization',
        relevance: 'Applies O(n) hash map lookup instead of O(n^2) nested loops.',
        description:
          'Return `[i, j]` indices of the two numbers in `nums` adding up to `target`.',
        fnName: 'twoSum',
        starterCode: `function twoSum(nums, target) {
  const seen = new Map();
  for (let i = 0; i < nums.length; i++) {
    const need = target - nums[i];
    if (seen.has(need)) return [seen.get(need), i];
    seen.set(nums[i], i);
  }
  return [];
}`,
        tests: [
          { args: [[2, 7, 11, 15], 9], expected: [0, 1], label: 'nums=[2,7,11,15], target=9' },
          { args: [[3, 2, 4], 6], expected: [1, 2], label: 'nums=[3,2,4], target=6' },
        ],
      },
    ],
  },
  {
    id: 'data-ai',
    label: 'Data Science, SQL & AI/ML',
    badge: 'Data & AI',
    subtitle: 'Descriptive statistics, SQL window-style Top-N ranking, missing value imputation, cosine similarity & scaling.',
    problems: [
      {
        id: 'ds-cosine-sim',
        title: '1. Cosine Similarity for RAG Vectors',
        difficulty: 'Intermediate',
        topic: 'LLM / Vector Retrieval',
        relevance: 'Core mathematical metric used to rank relevant knowledge chunks in RAG pipelines.',
        description:
          'Compute cosine similarity between equal-length numeric vectors `a` and `b`, rounded to 3 decimal places (`Math.round(sim * 1000) / 1000`). Return `0` if either vector norm is `0`.',
        fnName: 'cosineSimilarity',
        starterCode: `function cosineSimilarity(a, b) {
  let dot = 0, normA = 0, normB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  if (normA === 0 || normB === 0) return 0;
  const sim = dot / (Math.sqrt(normA) * Math.sqrt(normB));
  return Math.round(sim * 1000) / 1000;
}`,
        tests: [
          { args: [[1, 0], [1, 0]], expected: 1, label: 'Identical unit vectors' },
          { args: [[1, 0], [0, 1]], expected: 0, label: 'Orthogonal vectors' },
          { args: [[1, 2, 3], [2, 4, 6]], expected: 1, label: 'Collinear vectors' },
        ],
      },
      {
        id: 'ds-impute-mean',
        title: '2. Mean Imputation for Missing Data',
        difficulty: 'Easy',
        topic: 'Data Cleaning & Pandas',
        relevance: 'Replaces `null`/`undefined` readings with column average before ML training.',
        description:
          'Replace every `null` value in numeric array `values` with the rounded mean of the non-null entries (return `0` if all are null).',
        fnName: 'imputeMean',
        starterCode: `function imputeMean(values) {
  const valid = values.filter((v) => typeof v === 'number');
  const mean = valid.length ? Math.round(valid.reduce((s, v) => s + v, 0) / valid.length) : 0;
  return values.map((v) => (typeof v === 'number' ? v : mean));
}`,
        tests: [
          { args: [[10, null, 20, 30]], expected: [10, 20, 20, 30], label: 'Replace null with mean=20' },
          { args: [[null, null]], expected: [0, 0], label: 'All null -> 0' },
        ],
      },
      {
        id: 'ds-top-per-group',
        title: '3. SQL Window Top-Per-Category Rank',
        difficulty: 'Intermediate',
        topic: 'SQL Analytics / CTEs',
        relevance: 'Simulates SQL `ROW_NUMBER() OVER (PARTITION BY dept ORDER BY score DESC)`.',
        description:
          'Given `rows` (`[{ name, dept, score }]`), return an object mapping each `dept` to the `name` with the highest `score`.',
        fnName: 'topScorerByDept',
        starterCode: `function topScorerByDept(rows) {
  const best = {};
  for (const row of rows) {
    if (!best[row.dept] || row.score > best[row.dept].score) {
      best[row.dept] = row;
    }
  }
  const out = {};
  for (const dept of Object.keys(best)) {
    out[dept] = best[dept].name;
  }
  return out;
}`,
        tests: [
          {
            args: [[{ name: 'Asha', dept: 'AI', score: 85 }, { name: 'Ravi', dept: 'AI', score: 92 }, { name: 'Dev', dept: 'SQL', score: 78 }]],
            expected: { AI: 'Ravi', SQL: 'Dev' },
            label: 'Top scorer per department',
          },
        ],
      },
      {
        id: 'ds-minmax-scale',
        title: '4. Min-Max Feature Normalization (0–100)',
        difficulty: 'Easy',
        topic: 'ML Feature Engineering',
        relevance: 'Scales raw metrics uniformly before regression/K-Means distance calculations.',
        description:
          'Normalize array `nums` to `[0, 100]` integers using `Math.round(((x - min) / (max - min)) * 100)`. If `max === min`, return zeros.',
        fnName: 'minMaxScale',
        starterCode: `function minMaxScale(nums) {
  if (!nums.length) return [];
  const min = Math.min(...nums);
  const max = Math.max(...nums);
  if (max === min) return nums.map(() => 0);
  return nums.map((x) => Math.round(((x - min) / (max - min)) * 100));
}`,
        tests: [
          { args: [[10, 20, 30]], expected: [0, 50, 100], label: '[10, 20, 30]' },
          { args: [[5, 5, 5]], expected: [0, 0, 0], label: 'Constant values' },
        ],
      },
      {
        id: 'ds-f1-score',
        title: '5. Compute Model Precision, Recall & F1',
        difficulty: 'Intermediate',
        topic: 'ML Evaluation Metrics',
        relevance: 'Essential classification metric when accuracy alone is misleading.',
        description:
          'Given `tp`, `fp`, `fn`, compute `{ precision, recall, f1 }` as percentages rounded to 1 decimal (`Math.round(val * 1000) / 10`). Return `0` on zero division.',
        fnName: 'computeClassificationMetrics',
        starterCode: `function computeClassificationMetrics(tp, fp, fn) {
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const r1 = (v) => Math.round(v * 1000) / 10;
  return { precision: r1(precision), recall: r1(recall), f1: r1(f1) };
}`,
        tests: [
          { args: [8, 2, 2], expected: { precision: 80, recall: 80, f1: 80 }, label: 'tp=8, fp=2, fn=2' },
          { args: [0, 0, 0], expected: { precision: 0, recall: 0, f1: 0 }, label: 'Zero guard' },
        ],
      },
    ],
  },
  {
    id: 'core-sde',
    label: 'Core SDE, Java & DSA Algorithms',
    badge: 'DSA & OOP',
    subtitle: 'Classic product-company interview patterns: Stacks, Kadane DP, Two Pointers & Binary Search.',
    problems: [
      {
        id: 'sde-two-sum',
        title: '1. Two Sum (Hash Map)',
        difficulty: 'Easy',
        topic: 'Arrays / Hashing',
        relevance: 'Standard O(n) space-time trade-off pattern.',
        description: 'Return `[i, j]` indices of the two numbers in `nums` that add up to `target`.',
        fnName: 'twoSum',
        starterCode: `function twoSum(nums, target) {
  const seen = new Map();
  for (let i = 0; i < nums.length; i++) {
    const need = target - nums[i];
    if (seen.has(need)) return [seen.get(need), i];
    seen.set(nums[i], i);
  }
  return [];
}`,
        tests: [
          { args: [[2, 7, 11, 15], 9], expected: [0, 1], label: 'nums=[2,7,11,15], target=9' },
          { args: [[3, 2, 4], 6], expected: [1, 2], label: 'nums=[3,2,4], target=6' },
        ],
      },
      {
        id: 'sde-valid-parens',
        title: '2. Valid Balanced Parentheses',
        difficulty: 'Easy',
        topic: 'Stack',
        relevance: 'Used in compilers, expression parsers & syntax validators.',
        description: 'Return `true` if bracket string `s` (`()[]{}`) is balanced and properly nested.',
        fnName: 'isValid',
        starterCode: `function isValid(s) {
  const stack = [];
  const pairs = { ')': '(', '}': '{', ']': '[' };
  for (const ch of s) {
    if (ch === '(' || ch === '{' || ch === '[') stack.push(ch);
    else if (stack.pop() !== pairs[ch]) return false;
  }
  return stack.length === 0;
}`,
        tests: [
          { args: ['([{}])'], expected: true, label: 's="([{}])"' },
          { args: ['([)]'], expected: false, label: 's="([)]"' },
        ],
      },
      {
        id: 'sde-kadane',
        title: '3. Maximum Subarray Sum (Kadane)',
        difficulty: 'Intermediate',
        topic: 'Dynamic Programming',
        relevance: 'Optimal O(n) contiguous subarray optimization.',
        description: 'Return the largest possible sum of any non-empty contiguous subarray in `nums`.',
        fnName: 'maxSubArray',
        starterCode: `function maxSubArray(nums) {
  let curr = nums[0], best = nums[0];
  for (let i = 1; i < nums.length; i++) {
    curr = Math.max(nums[i], curr + nums[i]);
    best = Math.max(best, curr);
  }
  return best;
}`,
        tests: [
          { args: [[-2, 1, -3, 4, -1, 2, 1, -5, 4]], expected: 6, label: 'Max=6' },
          { args: [[5, 4, -1, 7, 8]], expected: 23, label: 'Max=23' },
        ],
      },
      {
        id: 'sde-merge-sorted',
        title: '4. Merge Two Sorted Arrays',
        difficulty: 'Easy',
        topic: 'Two Pointers',
        relevance: 'Core building block of Merge Sort and k-way log merging.',
        description: 'Merge two sorted integer arrays `a` and `b` into one sorted array.',
        fnName: 'mergeSorted',
        starterCode: `function mergeSorted(a, b) {
  const out = [];
  let i = 0, j = 0;
  while (i < a.length && j < b.length) {
    out.push(a[i] <= b[j] ? a[i++] : b[j++]);
  }
  while (i < a.length) out.push(a[i++]);
  while (j < b.length) out.push(b[j++]);
  return out;
}`,
        tests: [
          { args: [[1, 3, 5], [2, 4, 6]], expected: [1, 2, 3, 4, 5, 6], label: '[1,3,5] & [2,4,6]' },
        ],
      },
      {
        id: 'sde-binary-search',
        title: '5. Binary Search Index',
        difficulty: 'Easy',
        topic: 'Searching O(log n)',
        relevance: 'Fundamental logarithmic search pattern for sorted collections & B-tree indexes.',
        description: 'Return index of `target` in sorted array `nums` using O(log n) binary search, or `-1` if absent.',
        fnName: 'binarySearch',
        starterCode: `function binarySearch(nums, target) {
  let l = 0, r = nums.length - 1;
  while (l <= r) {
    const mid = Math.floor((l + r) / 2);
    if (nums[mid] === target) return mid;
    if (nums[mid] < target) l = mid + 1;
    else r = mid - 1;
  }
  return -1;
}`,
        tests: [
          { args: [[-1, 0, 3, 5, 9, 12], 9], expected: 4, label: 'Target=9 -> index 4' },
          { args: [[-1, 0, 3, 5, 9, 12], 2], expected: -1, label: 'Missing -> -1' },
        ],
      },
    ],
  },
  {
    id: 'devops-python',
    label: 'DevOps, Cloud & Python Automation',
    badge: 'Cloud / Scripts',
    subtitle: 'Server log aggregation, environment validation, SemVer comparison & exponential retry backoff.',
    problems: [
      {
        id: 'ops-log-counts',
        title: '1. Server Log Severity Summarizer',
        difficulty: 'Easy',
        topic: 'Monitoring & Observability',
        relevance: 'Aggregates microservice error/warn/info frequencies cleanly.',
        description:
          'Given log lines like `["INFO: started", "ERROR: timeout", "WARN: slow"]`, return `{ INFO, WARN, ERROR }` counts.',
        fnName: 'summarizeLogs',
        starterCode: `function summarizeLogs(lines) {
  const summary = { INFO: 0, WARN: 0, ERROR: 0 };
  for (const line of lines) {
    const level = String(line).split(':')[0].trim().toUpperCase();
    if (level in summary) summary[level]++;
  }
  return summary;
}`,
        tests: [
          {
            args: [['INFO: boot', 'ERROR: db down', 'ERROR: timeout', 'WARN: high cpu']],
            expected: { INFO: 1, WARN: 1, ERROR: 2 },
            label: 'Summarize 4 log lines',
          },
        ],
      },
      {
        id: 'ops-env-check',
        title: '2. Production Env Variable Guard',
        difficulty: 'Easy',
        topic: 'Cloud Configuration',
        relevance: 'Prevents deploying broken containers missing required env keys.',
        description:
          'Given `envObj` and `requiredKeys`, return a sorted array of missing or whitespace-only keys.',
        fnName: 'findMissingEnvKeys',
        starterCode: `function findMissingEnvKeys(envObj, requiredKeys) {
  return requiredKeys
    .filter((k) => !envObj[k] || String(envObj[k]).trim() === '')
    .sort();
}`,
        tests: [
          {
            args: [{ MONGODB_URI: 'mongodb+srv://...', JWT_SECRET: '  ' }, ['MONGODB_URI', 'JWT_SECRET', 'BREVO_API_KEY']],
            expected: ['BREVO_API_KEY', 'JWT_SECRET'],
            label: 'Detect missing & blank vars',
          },
        ],
      },
      {
        id: 'ops-semver',
        title: '3. Semantic Version Comparator',
        difficulty: 'Intermediate',
        topic: 'CI/CD Releases',
        relevance: 'Compares package/container version tags (`major.minor.patch`) in deployment pipelines.',
        description:
          'Compare SemVer strings `v1` and `v2`: return `1` if `v1 > v2`, `-1` if `v1 < v2`, `0` if equal.',
        fnName: 'compareSemver',
        starterCode: `function compareSemver(v1, v2) {
  const a = v1.split('.').map(Number);
  const b = v2.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((a[i] || 0) > (b[i] || 0)) return 1;
    if ((a[i] || 0) < (b[i] || 0)) return -1;
  }
  return 0;
}`,
        tests: [
          { args: ['2.10.0', '2.4.9'], expected: 1, label: '2.10.0 > 2.4.9' },
          { args: ['1.2.3', '1.2.3'], expected: 0, label: 'Equal versions' },
          { args: ['1.0.0', '2.0.0'], expected: -1, label: '1.0.0 < 2.0.0' },
        ],
      },
      {
        id: 'ops-backoff',
        title: '4. Exponential Retry Backoff Calculator',
        difficulty: 'Easy',
        topic: 'Resilient APIs',
        relevance: 'Computes bounded retry delays (`baseMs * 2^attempt`) capped at `maxMs`.',
        description:
          'Given `baseMs`, `attempt` (0-indexed), and `maxMs`, return `Math.min(maxMs, baseMs * (2 ** attempt))`.',
        fnName: 'computeBackoffMs',
        starterCode: `function computeBackoffMs(baseMs, attempt, maxMs) {
  return Math.min(maxMs, baseMs * Math.pow(2, attempt));
}`,
        tests: [
          { args: [500, 0, 5000], expected: 500, label: 'Attempt 0 -> 500ms' },
          { args: [500, 3, 5000], expected: 4000, label: 'Attempt 3 -> 4000ms' },
          { args: [500, 5, 5000], expected: 5000, label: 'Capped at 5000ms' },
        ],
      },
    ],
  },
  {
    id: 'qa-sdet',
    label: 'QA & SDET Automation',
    badge: 'Test Engineering',
    subtitle: 'API assertions, flaky test detection, PII masking & boundary value checks.',
    problems: [
      {
        id: 'qa-flaky',
        title: '1. Flaky Test Suite Detector',
        difficulty: 'Easy',
        topic: 'CI Test Reliability',
        relevance: 'Identifies tests whose failure rate exceeds 20% across CI runs.',
        description:
          'Given `runs` (`[{ name, passed }]`), return sorted names of tests where failure rate (`fails / total`) is strictly `> 0.2`.',
        fnName: 'findFlakyTests',
        starterCode: `function findFlakyTests(runs) {
  const stats = {};
  for (const r of runs) {
    if (!stats[r.name]) stats[r.name] = { total: 0, fails: 0 };
    stats[r.name].total++;
    if (!r.passed) stats[r.name].fails++;
  }
  return Object.keys(stats)
    .filter((name) => stats[name].fails / stats[name].total > 0.2)
    .sort();
}`,
        tests: [
          {
            args: [[
              { name: 'loginTest', passed: true },
              { name: 'loginTest', passed: false },
              { name: 'healthTest', passed: true },
            ]],
            expected: ['loginTest'],
            label: '50% fail rate flagged',
          },
        ],
      },
      {
        id: 'qa-mask-pii',
        title: '2. Mask Email PII in Test Reports',
        difficulty: 'Easy',
        topic: 'Test Data Privacy',
        relevance: 'Redacts sensitive email addresses before logging CI artifacts.',
        description:
          'Given `email` (`user@domain.com`), keep the first 2 characters of local part, replace the middle with `***`, and preserve `@domain.com`.',
        fnName: 'maskTestEmail',
        starterCode: `function maskTestEmail(email) {
  const [local, domain] = String(email).split('@');
  if (!domain) return '***';
  return local.slice(0, 2) + '***@' + domain;
}`,
        tests: [
          { args: ['harsh@gmail.com'], expected: 'ha***@gmail.com', label: 'harsh@gmail.com' },
        ],
      },
      {
        id: 'qa-boundary',
        title: '3. Boundary Score Classifier',
        difficulty: 'Easy',
        topic: 'Equivalence Partitioning',
        relevance: 'Verifies edge-case grading cutoffs cleanly.',
        description:
          'Return `"Invalid"` if score < 0 or > 100, `"Pass"` if >= 60, else `"Retake"`.',
        fnName: 'classifyScore',
        starterCode: `function classifyScore(score) {
  if (typeof score !== 'number' || score < 0 || score > 100) return 'Invalid';
  return score >= 60 ? 'Pass' : 'Retake';
}`,
        tests: [
          { args: [60], expected: 'Pass', label: 'Boundary 60 -> Pass' },
          { args: [59], expected: 'Retake', label: 'Boundary 59 -> Retake' },
          { args: [101], expected: 'Invalid', label: 'Out of bounds 101' },
        ],
      },
    ],
  },
];

export const resolveTrackIdForCareer = (careerTitle = '') => {
  const t = String(careerTitle || '').toLowerCase();
  if (!t || t === 'not selected') return 'fullstack';
  if (/cyber|security|soc|pentest|infosec/.test(t)) return 'cybersecurity';
  if (/data|sql|analytics|scientist|ml|ai|generative|prompt|database|dba/.test(t)) return 'data-ai';
  if (/front|ui|ux|mobile|react native|ios|android/.test(t)) return 'frontend';
  if (/qa|sdet|test|quality/.test(t)) return 'qa-sdet';
  if (/devops|cloud|python|sre|infra/.test(t)) return 'devops-python';
  if (/java|sde|software development engineer/.test(t)) return 'core-sde';
  return 'fullstack';
};
