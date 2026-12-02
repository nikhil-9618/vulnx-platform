import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search, ShieldCheck } from "lucide-react";
import { api, queryString } from "@/lib/api";
import { formatDate, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, EmptyState, Input, PageHeader, Table, TBody, TD, TH, THead, TR } from "@/components/ui";

interface AuditEntry {
  id: string;
  action: string;
  entity_type: string;
  entity_id: string | null;
  actor: string;
  metadata: Record<string, unknown>;
  ip_address: string | null;
  request_id: string | null;
  created_at: string;
}

export function AuditPage() {
  const [q, setQ] = useState("");
  const [action, setAction] = useState("");
  const [page, setPage] = useState(1);
  const audit = useQuery({
    queryKey: ["audit", q, action, page],
    queryFn: () => api.get<{ items: AuditEntry[]; total: number }>(`/audit${queryString({ q, action, page, size: 50 })}`),
  });

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Append-only"
        title="Audit log"
        description="Authentication, asset verification, authorization decisions, scan control, triage, reports and administrative actions are recorded with actor, IP and request ID."
      />

      <Card>
        <CardContent className="flex flex-wrap gap-2">
          <form className="flex flex-1 flex-wrap gap-2" onSubmit={(event) => { event.preventDefault(); setPage(1); }}>
            <div className="relative min-w-[240px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden />
              <Input value={q} onChange={(event) => setQ(event.target.value)} placeholder="Search action, actor email or entity id" className="pl-8" aria-label="Search audit log" />
            </div>
            <Input value={action} onChange={(event) => setAction(event.target.value)} placeholder="Filter action prefix, e.g. assessment." className="max-w-[260px]" aria-label="Action filter" />
            <Button type="submit" size="sm" variant="secondary">Search</Button>
          </form>
        </CardContent>
        {audit.isLoading ? <PageLoader message="Loading audit trail" /> : null}
        {audit.error ? <PageError error={audit.error} /> : null}
        {audit.data?.items.length === 0 ? <EmptyState icon={<ShieldCheck className="h-5 w-5" />} title="No audit entries match" description="Try clearing the filters. Entries are written by the server for every sensitive operation." /> : null}
        {audit.data?.items.length ? (
          <>
            <Table>
              <THead><TR><TH>When</TH><TH>Action</TH><TH>Actor</TH><TH>Entity</TH><TH>IP</TH><TH>Details</TH></TR></THead>
              <TBody>{audit.data.items.map((entry) => (
                <TR key={entry.id}>
                  <TD className="whitespace-nowrap text-[10px] text-muted-foreground">{formatDate(entry.created_at)}</TD>
                  <TD className="text-[11px] font-medium">{titleCase(entry.action.replace(/\./g, " "))}</TD>
                  <TD className="text-[11px]">{entry.actor}</TD>
                  <TD className="text-[10px] text-muted-foreground">{entry.entity_type}{entry.entity_id ? <span className="block max-w-[140px] truncate font-mono text-[9px]">{entry.entity_id}</span> : null}</TD>
                  <TD className="font-mono text-[9px] text-muted-foreground">{entry.ip_address ?? "—"}</TD>
                  <TD className="max-w-[240px]">
                    {Object.keys(entry.metadata ?? {}).length ? (
                      <details>
                        <summary className="cursor-pointer text-[10px] text-primary">Metadata</summary>
                        <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap break-all rounded border border-border bg-[#050b16] p-1.5 font-mono text-[9px] text-muted">{JSON.stringify(entry.metadata, null, 2)}</pre>
                      </details>
                    ) : <span className="text-[10px] text-muted-foreground">—</span>}
                  </TD>
                </TR>
              ))}</TBody>
            </Table>
            <div className="flex items-center justify-between border-t border-border px-4 py-2 text-[11px] text-muted-foreground">
              <span>{audit.data.total} entries · page {page}</span>
              <div className="flex gap-1">
                <Button size="sm" variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
                <Button size="sm" variant="ghost" disabled={(audit.data.items.length ?? 0) < 50} onClick={() => setPage(page + 1)}>Next</Button>
              </div>
            </div>
          </>
        ) : null}
      </Card>

      <Card>
        <CardHeader><CardTitle>Integrity</CardTitle><CardDescription>The audit trail is written by the backend, never by the browser. Triage and evidence history have their own append-only records.</CardDescription></CardHeader>
        <CardContent className="text-[11px] text-muted-foreground">
          Administrative operations produce platform-level audit entries as well. Customer source code and secrets are not exposed in this view.
        </CardContent>
      </Card>
    </div>
  );
}
