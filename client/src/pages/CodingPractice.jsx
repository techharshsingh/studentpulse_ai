import { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Terminal,
  Play,
  RotateCcw,
  CheckCircle2,
  XCircle,
  ArrowLeft,
  Clock,
  Code2,
  Target,
  Sparkles,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { CODING_TRACKS, resolveTrackIdForCareer } from '../data/codingTracks';

export function CodingPractice() {
  const { profile } = useAuth();
  const targetCareer = profile?.targetCareerTitle || '';
  const recommendedTrackId = resolveTrackIdForCareer(targetCareer);

  const [selectedTrackId, setSelectedTrackId] = useState(recommendedTrackId);
  const currentTrack = CODING_TRACKS.find((t) => t.id === selectedTrackId) || CODING_TRACKS[0];

  const [selectedProblemId, setSelectedProblemId] = useState(currentTrack.problems[0].id);
  const [codeMap, setCodeMap] = useState(() => {
    const map = {};
    CODING_TRACKS.forEach((tr) => {
      tr.problems.forEach((p) => {
        map[p.id] = p.starterCode;
      });
    });
    return map;
  });
  const [results, setResults] = useState(null);
  const [logs, setLogs] = useState([]);
  const [runtimeError, setRuntimeError] = useState('');

  // Auto-sync track when student's profile target career loads or changes
  useEffect(() => {
    const nextTrackId = resolveTrackIdForCareer(targetCareer);
    const nextTrack = CODING_TRACKS.find((t) => t.id === nextTrackId) || CODING_TRACKS[0];
    setSelectedTrackId(nextTrack.id);
    setSelectedProblemId(nextTrack.problems[0].id);
    setResults(null);
    setLogs([]);
    setRuntimeError('');
  }, [targetCareer]);

  const problem =
    currentTrack.problems.find((p) => p.id === selectedProblemId) || currentTrack.problems[0];
  const currentCode = codeMap[problem.id] ?? problem.starterCode;

  const handleTrackChange = (trackId) => {
    const nextTrack = CODING_TRACKS.find((t) => t.id === trackId) || CODING_TRACKS[0];
    setSelectedTrackId(nextTrack.id);
    setSelectedProblemId(nextTrack.problems[0].id);
    setResults(null);
    setLogs([]);
    setRuntimeError('');
  };

  const handleSelectProblem = (id) => {
    setSelectedProblemId(id);
    setResults(null);
    setLogs([]);
    setRuntimeError('');
  };

  const handleReset = () => {
    setCodeMap((prev) => ({ ...prev, [problem.id]: problem.starterCode }));
    setResults(null);
    setLogs([]);
    setRuntimeError('');
  };

  const handleRunTests = () => {
    setRuntimeError('');
    const capturedLogs = [];
    const mockConsole = {
      log: (...items) =>
        capturedLogs.push(
          items.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(' ')
        ),
    };

    try {
      const factory = new Function(
        'console',
        `"use strict";\n${currentCode}\nif (typeof ${problem.fnName} !== 'function') { throw new Error('Expected function ${problem.fnName} to be defined'); }\nreturn ${problem.fnName};`
      );
      const userFn = factory(mockConsole);

      const caseResults = problem.tests.map((tc, idx) => {
        const clonedArgs = JSON.parse(JSON.stringify(tc.args));
        const t0 = performance.now();
        let actual;
        let err = null;
        try {
          actual = userFn(...clonedArgs);
        } catch (e) {
          err = e.message;
        }
        const elapsedMs = Number((performance.now() - t0).toFixed(2));
        const passed = !err && JSON.stringify(actual) === JSON.stringify(tc.expected);
        return {
          index: idx + 1,
          label: tc.label,
          expected: JSON.stringify(tc.expected),
          actual: err ? `Error: ${err}` : JSON.stringify(actual),
          passed,
          elapsedMs,
        };
      });

      setLogs(capturedLogs);
      setResults(caseResults);
    } catch (err) {
      setLogs(capturedLogs);
      setResults(null);
      setRuntimeError(err.message || 'Syntax or runtime error in code.');
    }
  };

  const passedCount = results ? results.filter((r) => r.passed).length : 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 bg-white border border-slate-200 rounded-2xl p-5 shadow-sm">
        <div className="flex items-start sm:items-center gap-3 min-w-0">
          <div className="w-11 h-11 rounded-xl bg-slate-900 text-emerald-400 flex items-center justify-center shrink-0">
            <Terminal className="w-6 h-6" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-1">
              <span className="text-[10px] font-extrabold uppercase px-2 py-0.5 rounded bg-brand-50 text-brand-700 border border-brand-200">
                {currentTrack.badge}
              </span>
              {targetCareer && targetCareer !== 'Not Selected' && (
                <span className="inline-flex items-center gap-1 text-[10px] font-extrabold uppercase px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200">
                  <Target className="w-3 h-3" />
                  Matched to Goal: {targetCareer}
                </span>
              )}
            </div>
            <h1 className="text-xl font-bold text-slate-900">{currentTrack.label} — Coding Sandbox</h1>
            <p className="text-xs text-slate-500 mt-0.5">{currentTrack.subtitle}</p>
          </div>
        </div>

        <Link
          to="/assessments"
          className="inline-flex items-center justify-center gap-2 px-3.5 py-2 rounded-xl border border-slate-200 text-sm font-medium text-slate-700 hover:bg-slate-50 shrink-0 w-fit"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Skill Assessments
        </Link>
      </div>

      {/* Career Track Switcher */}
      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-extrabold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-brand-600" />
            Career-Aligned Challenge Tracks ({CODING_TRACKS.length} Specializations)
          </span>
          <span className="text-[11px] text-slate-400">
            Auto-selected from your Target Career • Switch anytime
          </span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {CODING_TRACKS.map((tr) => {
            const active = tr.id === currentTrack.id;
            const isGoalMatch = tr.id === recommendedTrackId && targetCareer && targetCareer !== 'Not Selected';
            return (
              <button
                key={tr.id}
                type="button"
                onClick={() => handleTrackChange(tr.id)}
                className={`px-3 py-1.5 rounded-xl text-xs font-bold transition-all border flex items-center gap-1.5 ${
                  active
                    ? 'bg-slate-900 text-white border-slate-900 shadow-sm'
                    : 'bg-slate-50 text-slate-600 border-slate-200 hover:bg-slate-100'
                }`}
              >
                <span>{tr.label}</span>
                {isGoalMatch && (
                  <span
                    className={`text-[9px] px-1.5 py-0.5 rounded-full uppercase ${
                      active ? 'bg-emerald-500 text-slate-950' : 'bg-emerald-100 text-emerald-700'
                    }`}
                  >
                    Goal
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Workspace Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-4 space-y-4 min-w-0">
          <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm space-y-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-500 px-1">
              {currentTrack.label} Challenges ({currentTrack.problems.length})
            </h2>
            {currentTrack.problems.map((p) => (
              <button
                key={p.id}
                onClick={() => handleSelectProblem(p.id)}
                className={`w-full text-left p-3 rounded-xl border transition ${
                  p.id === problem.id
                    ? 'border-blue-600 bg-blue-50/70'
                    : 'border-slate-200 hover:bg-slate-50'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm text-slate-900">{p.title}</span>
                  <span
                    className={`text-[11px] px-2 py-0.5 rounded-full font-medium shrink-0 ${
                      p.difficulty === 'Easy'
                        ? 'bg-emerald-50 text-emerald-700'
                        : 'bg-amber-50 text-amber-700'
                    }`}
                  >
                    {p.difficulty}
                  </span>
                </div>
                <p className="text-xs text-slate-500 mt-1">{p.topic}</p>
              </button>
            ))}
          </div>

          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-2.5">
            <h3 className="font-bold text-slate-900 text-sm flex items-center gap-2">
              <Code2 className="w-4 h-4 text-blue-600" />
              Problem Statement
            </h3>
            <p className="text-sm text-slate-700 leading-relaxed">{problem.description}</p>
            {problem.relevance && (
              <p className="text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-xl p-2.5">
                <strong>Role Relevance:</strong> {problem.relevance}
              </p>
            )}
            <div className="pt-2 border-t border-slate-100 text-xs text-slate-500">
              Expected signature: <code className="text-blue-700 font-semibold">{problem.fnName}(...)</code>
            </div>
          </div>
        </div>

        <div className="lg:col-span-8 space-y-4 min-w-0">
          <div className="bg-slate-900 rounded-2xl border border-slate-800 overflow-hidden shadow-sm">
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-slate-800 bg-slate-950">
              <span className="text-xs font-mono text-slate-300 truncate">
                {currentTrack.id}/{problem.fnName}.js
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleReset}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Reset
                </button>
                <button
                  onClick={handleRunTests}
                  className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500 text-slate-950 hover:bg-emerald-400"
                >
                  <Play className="w-3.5 h-3.5" />
                  Run Test Cases
                </button>
              </div>
            </div>
            <textarea
              value={currentCode}
              onChange={(e) => setCodeMap((prev) => ({ ...prev, [problem.id]: e.target.value }))}
              rows={15}
              spellCheck={false}
              className="w-full bg-slate-900 text-emerald-100 font-mono text-xs sm:text-sm p-4 focus:outline-none resize-y"
            />
          </div>

          {runtimeError && (
            <div className="bg-red-50 border border-red-200 rounded-2xl p-4 text-sm text-red-700 font-mono">
              {runtimeError}
            </div>
          )}

          {results && (
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-bold text-slate-900">Test Case Output</h3>
                <span
                  className={`text-xs font-semibold px-3 py-1 rounded-full ${
                    passedCount === results.length
                      ? 'bg-emerald-50 text-emerald-700'
                      : 'bg-amber-50 text-amber-700'
                  }`}
                >
                  {passedCount} / {results.length} Passed
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {results.map((r) => (
                  <div
                    key={r.index}
                    className={`rounded-xl border p-3.5 text-xs space-y-1 min-w-0 ${
                      r.passed ? 'border-emerald-200 bg-emerald-50/40' : 'border-red-200 bg-red-50/40'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900 flex items-center gap-1.5">
                        {r.passed ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                        ) : (
                          <XCircle className="w-4 h-4 text-red-600" />
                        )}
                        Case {r.index}
                      </span>
                      <span className="text-slate-500 inline-flex items-center gap-1">
                        <Clock className="w-3 h-3" /> {r.elapsedMs} ms
                      </span>
                    </div>
                    <p className="text-slate-600 font-mono truncate">Input: {r.label}</p>
                    <p className="text-slate-700 font-mono break-all">Expected: {r.expected}</p>
                    <p className={`font-mono break-all ${r.passed ? 'text-emerald-700' : 'text-red-700'}`}>
                      Output: {r.actual}
                    </p>
                  </div>
                ))}
              </div>

              {logs.length > 0 && (
                <div className="bg-slate-950 text-slate-200 rounded-xl p-3 font-mono text-xs space-y-1 overflow-x-auto">
                  <div className="text-slate-400">Console Output:</div>
                  {logs.map((line, i) => (
                    <div key={i}>{line}</div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
export default CodingPractice;
