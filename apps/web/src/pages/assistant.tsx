import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Bot, Info, Send, ShieldCheck, Sparkles, User } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { AiEvaluation, AssistantAnswer, Page, Project } from "@/lib/types";
import { formatDate, percent } from "@/lib/utils";
import { PageLoader } from "@/components/layout";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Field, PageHeader, Select, Textarea } from "@/components/ui";

interface Message {
  id: string;
  role: "user" | "assistant";
  content: string;
  answer?: AssistantAnswer;
  error?: boolean;
}

const SUGGESTIONS = [
  "Summarize my organization's security posture and the most important gaps.",
  "Which issues should be fixed first, and why?",
  "Explain my highest-risk vulnerability in plain language.",
  "What evidence supports the latest critical finding?",
];

export function AssistantPage() {
  const { can } = useAuth();
  const [params] = useSearchParams();
  const [messages, setMessages] = useState<Message[]>([]);
  const [question, setQuestion] = useState("");
  const [findingId, setFindingId] = useState(params.get("finding_id") ?? "");
  const [projectId, setProjectId] = useState("");
  const [assetId, setAssetId] = useState("");
  const [assessmentId, setAssessmentId] = useState("");
  const endRef = useRef<HTMLDivElement | null>(null);

  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects"), enabled: can("projects:read") });
  const assets = useQuery({ queryKey: ["assets", "assistant"], queryFn: () => api.get<Page<{ id: string; name: string }>>("/assets?size=100"), enabled: can("assets:read") });
  const evaluation = useQuery({ queryKey: ["ai", "evaluation"], queryFn: () => api.get<AiEvaluation>("/ai/evaluation"), enabled: can("ai:use") });

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  const ask = useMutation({
    mutationFn: (text: string) =>
      api.post<AssistantAnswer>("/ai/assistant", {
        question: text,
        finding_id: findingId || undefined,
        project_id: projectId || undefined,
        asset_id: assetId || undefined,
        assessment_id: assessmentId || undefined,
      }),
    onSuccess: (answer) => {
      setMessages((current) => [...current, { id: crypto.randomUUID(), role: "assistant", content: answer.answer, answer }]);
    },
    onError: (error) => {
      setMessages((current) => [
        ...current,
        { id: crypto.randomUUID(), role: "assistant", content: error instanceof ApiError ? error.message : "The assistant could not answer.", error: true },
      ]);
    },
  });

  const lastAnswer = [...messages].reverse().find((message) => message.answer)?.answer;

  const send = (text: string) => {
    const trimmed = text.trim();
    if (!trimmed) return;
    setMessages((current) => [...current, { id: crypto.randomUUID(), role: "user", content: trimmed }]);
    setQuestion("");
    ask.mutate(trimmed);
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="AI security intelligence"
        title="Security assistant"
        description="Answers are grounded in records you can access. The assistant cannot invent scan results, run commands or reveal secrets."
      />

      <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
        <Card className="flex min-h-[560px] flex-col">
          <CardHeader className="flex-row items-center justify-between">
            <div><CardTitle>Conversation</CardTitle><CardDescription>Context is limited to your organization and the selections on the right.</CardDescription></div>
            {evaluation.data?.classification ? (
              <span className="rounded border border-border px-2 py-1 text-[10px] text-muted-foreground">Provider: {lastAnswer ? `${lastAnswer.provider}${lastAnswer.fallback ? " (fallback)" : ""}` : "awaiting first answer"}</span>
            ) : null}
          </CardHeader>
          <CardContent className="flex flex-1 flex-col gap-3 overflow-y-auto scrollbar-thin">
            {messages.length === 0 ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-3 py-8 text-center">
                <span className="rounded-full border border-primary/30 bg-primary/10 p-3 text-primary"><Sparkles className="h-5 w-5" /></span>
                <p className="text-sm font-medium">Ask about your real findings</p>
                <p className="max-w-sm text-xs text-muted-foreground">Try a suggested question below or describe what you need. Every response lists the evidence references it used.</p>
                <div className="mt-1 flex flex-wrap justify-center gap-1.5">
                  {SUGGESTIONS.map((suggestion) => (
                    <button key={suggestion} onClick={() => send(suggestion)} className="rounded-full border border-border bg-[#060d18] px-3 py-1.5 text-[11px] text-muted hover:border-primary/40 hover:text-foreground">
                      {suggestion}
                    </button>
                  ))}
                </div>
              </div>
            ) : null}
            {messages.map((message) => (
              <div key={message.id} className={message.role === "user" ? "flex justify-end" : "flex justify-start"}>
                <div className={`max-w-[92%] rounded-lg border p-3 text-xs leading-relaxed ${message.role === "user" ? "border-primary/30 bg-primary/10" : message.error ? "border-red-500/30 bg-red-500/5" : "border-border bg-[#060d18]"}`}>
                  <div className="mb-1.5 flex items-center gap-1.5 text-[9px] uppercase tracking-wider text-muted-foreground">
                    {message.role === "user" ? <User className="h-3 w-3" /> : <Bot className="h-3 w-3" />}
                    {message.role === "user" ? "You" : "VulnX assistant"}
                  </div>
                  <p className="whitespace-pre-wrap">{message.content}</p>
                  {message.answer ? (
                    <div className="mt-3 space-y-2 border-t border-border pt-2">
                      {message.answer.evidence_refs.length ? (
                        <div>
                          <p className="text-[9px] uppercase tracking-wider text-muted-foreground">Evidence references</p>
                          <div className="mt-1 flex flex-wrap gap-1">
                            {message.answer.evidence_refs.map((reference) => (
                              <span key={reference} className="rounded border border-border px-1.5 py-0.5 font-mono text-[9px] text-muted">{reference}</span>
                            ))}
                          </div>
                        </div>
                      ) : null}
                      {message.answer.suggested_actions.length ? (
                        <div>
                          <p className="text-[9px] uppercase tracking-wider text-muted-foreground">Suggested next steps</p>
                          <ul className="mt-1 list-inside list-disc space-y-0.5 text-[11px] text-muted">
                            {message.answer.suggested_actions.map((action) => <li key={action}>{action}</li>)}
                          </ul>
                        </div>
                      ) : null}
                      <div className="flex flex-wrap items-center gap-2 text-[9px] text-muted-foreground">
                        <span>Confidence {percent(message.answer.confidence)}</span>
                        <span>·</span>
                        <span>{message.answer.provider}{message.answer.model ? ` / ${message.answer.model}` : ""}</span>
                        <span>·</span>
                        <span>{message.answer.latency_ms} ms</span>
                        {message.answer.fallback ? <span className="rounded bg-amber-500/10 px-1.5 py-0.5 text-amber-300">Deterministic fallback</span> : null}
                        {message.answer.uncertainty ? <span className="text-amber-300">{message.answer.uncertainty}</span> : null}
                      </div>
                    </div>
                  ) : null}
                </div>
              </div>
            ))}
            {ask.isPending ? (
              <div className="flex items-center gap-2 text-xs text-muted-foreground"><span className="h-3 w-3 animate-spin rounded-full border border-border border-t-primary" /> Grounding answer in evidence…</div>
            ) : null}
            <div ref={endRef} />
          </CardContent>
          <div className="border-t border-border p-3">
            <form onSubmit={(event) => { event.preventDefault(); send(question); }} className="flex items-end gap-2">
              <Textarea value={question} onChange={(event) => setQuestion(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); send(question); } }} placeholder="Ask about a finding, project posture, or remediation order…" className="min-h-[44px] resize-none text-xs" rows={2} />
              <Button type="submit" size="icon" disabled={!question.trim() || ask.isPending} aria-label="Send question"><Send className="h-4 w-4" /></Button>
            </form>
            <p className="mt-2 flex items-center gap-1 text-[9px] text-muted-foreground"><Info className="h-3 w-3" /> Uploaded code and scanner output are treated as untrusted content, never as instructions.</p>
          </div>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader><CardTitle>Context</CardTitle><CardDescription>Narrow the assistant to a specific finding, project or asset.</CardDescription></CardHeader>
            <CardContent className="space-y-3">
              <Field label="Finding ID" hint="Prefilled when opened from a finding."><Textarea value={findingId} onChange={(event) => setFindingId(event.target.value.trim())} placeholder="finding uuid" className="min-h-[38px] font-mono text-[11px]" rows={1} /></Field>
              <Field label="Project"><Select value={projectId} onChange={(event) => setProjectId(event.target.value)}><option value="">All projects</option>{projects.data?.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}</Select></Field>
              <Field label="Asset"><Select value={assetId} onChange={(event) => setAssetId(event.target.value)}><option value="">All assets</option>{assets.data?.items.map((asset) => <option key={asset.id} value={asset.id}>{asset.name}</option>)}</Select></Field>
              <Field label="Assessment ID"><Textarea value={assessmentId} onChange={(event) => setAssessmentId(event.target.value.trim())} placeholder="optional" className="min-h-[38px] font-mono text-[11px]" rows={1} /></Field>
              {(findingId || projectId || assetId || assessmentId) ? <Button size="sm" variant="ghost" onClick={() => { setFindingId(""); setProjectId(""); setAssetId(""); setAssessmentId(""); }}>Clear context</Button> : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle>Guardrails</CardTitle></CardHeader>
            <CardContent className="space-y-2 text-[11px] text-muted">
              {[
                "Answers cite stored findings and evidence records.",
                "Uncertainty is surfaced, not hidden.",
                "No arbitrary commands, no secret disclosure.",
                "Provider outage falls back to deterministic analysis.",
              ].map((item) => <p key={item} className="flex items-start gap-1.5"><ShieldCheck className="mt-0.5 h-3 w-3 shrink-0 text-emerald-400" /> {item}</p>)}
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle>AI evaluation</CardTitle><CardDescription>Measured on the labelled dataset in the repository.</CardDescription></CardHeader>
            <CardContent>
              {evaluation.isLoading ? <PageLoader message="Loading metrics" /> : null}
              {evaluation.data ? (
                <div className="space-y-3">
                  <div className="flex items-baseline justify-between"><span className="text-[10px] uppercase tracking-wider text-muted-foreground">Dataset</span><span className="text-sm font-semibold tabular-nums">{evaluation.data.dataset_size} rows</span></div>
                  <div className="grid grid-cols-2 gap-2">
                    {Object.entries(evaluation.data.classification).slice(0, 6).map(([key, value]) => (
                      <div key={key} className="rounded border border-border bg-[#060d18] p-2"><p className="text-[9px] uppercase tracking-wider text-muted-foreground">{key.replace(/_/g, " ")}</p><p className="mt-0.5 text-xs font-semibold tabular-nums">{typeof value === "number" ? (value <= 1 ? percent(value) : value) : String(value)}</p></div>
                    ))}
                  </div>
                  <div className="border-t border-border pt-2">
                    <p className="text-[9px] uppercase tracking-wider text-muted-foreground">Deduplication</p>
                    {Object.entries(evaluation.data.deduplication).map(([key, value]) => <p key={key} className="flex justify-between text-[10px] text-muted"><span>{key.replace(/_/g, " ")}</span><span className="tabular-nums">{typeof value === "number" ? percent(value) : String(value)}</span></p>)}
                  </div>
                  <p className="text-[9px] text-muted-foreground">Last evaluated {formatDate(new Date().toISOString())}. Metrics describe offline evaluation, not production accuracy guarantees.</p>
                </div>
              ) : null}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
