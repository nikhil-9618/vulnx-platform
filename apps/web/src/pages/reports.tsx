import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileBarChart, FileJson, FileSpreadsheet, Plus } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, queryString } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Assessment, Page, Report } from "@/lib/types";
import { formatBytes, formatDate } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Dialog, EmptyState, Field, PageHeader, Select, Table, TBody, TD, TH, THead, TR } from "@/components/ui";

export function ReportsPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState(false);
  const [assessmentId, setAssessmentId] = useState("");
  const [format, setFormat] = useState("pdf");

  const reports = useQuery({ queryKey: ["reports", page], queryFn: () => api.get<Page<Report>>(`/reports${queryString({ page, size: 25 })}`) });
  const assessments = useQuery({
    queryKey: ["assessments", "completed-for-reports"],
    queryFn: () => api.get<Page<Assessment>>("/assessments?size=100&state=completed"),
    enabled: can("reports:generate"),
  });

  const generate = useMutation({
    mutationFn: () => api.post<Report>("/reports", { assessment_id: assessmentId, format }),
    onSuccess: (report) => {
      setOpen(false);
      toast.success("Report generated", { description: `${report.filename} · ${formatBytes(report.size_bytes)}` });
      void queryClient.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not generate report"),
  });

  const totalPages = Math.max(1, Math.ceil((reports.data?.total ?? 0) / 25));

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Deliverables"
        title="Reports"
        description="Assessment reports include scope, engines, severity breakdown, evidence references, remediation guidance, limitations and a security disclaimer."
        actions={can("reports:generate") ? <Button size="sm" onClick={() => setOpen(true)}><Plus className="h-3.5 w-3.5" /> Generate report</Button> : undefined}
      />

      <Card>
        {reports.isLoading ? <PageLoader message="Loading reports" /> : null}
        {reports.error ? <PageError error={reports.error} /> : null}
        {reports.data?.items.length === 0 ? (
          <EmptyState icon={<FileBarChart className="h-5 w-5" />} title="No reports yet" description="Generate a report from any completed assessment. PDF, CSV and JSON are produced from persisted findings." action={can("reports:generate") ? <Button size="sm" variant="outline" onClick={() => setOpen(true)}>Generate your first report</Button> : undefined} />
        ) : null}
        {reports.data?.items.length ? (
          <>
            <Table>
              <THead><TR><TH>Report</TH><TH>Format</TH><TH>State</TH><TH>Size</TH><TH>Created</TH><TH>Checksum</TH><TH /></TR></THead>
              <TBody>{reports.data.items.map((report) => (
                <TR key={report.id}>
                  <TD className="text-xs">{report.filename}</TD>
                  <TD>
                    <span className="flex items-center gap-1 text-[10px] uppercase text-muted">
                      {report.format === "json" ? <FileJson className="h-3 w-3" /> : <FileSpreadsheet className="h-3 w-3" />} {report.format}
                    </span>
                  </TD>
                  <TD><span className={`text-[10px] uppercase tracking-wide ${report.state === "ready" ? "text-emerald-300" : report.state === "failed" ? "text-red-300" : "text-amber-300"}`}>{report.state}</span></TD>
                  <TD className="text-[10px] text-muted">{formatBytes(report.size_bytes)}</TD>
                  <TD className="text-[10px] text-muted-foreground">{formatDate(report.created_at)}</TD>
                  <TD className="max-w-[130px] truncate font-mono text-[9px] text-muted-foreground" title={report.checksum ?? undefined}>{report.checksum ?? "—"}</TD>
                  <TD>
                    <Button size="sm" variant="ghost" disabled={report.state !== "ready"} onClick={() => void api.download(`/reports/${report.id}/download`, report.filename)}>
                      <Download className="h-3.5 w-3.5" /> Download
                    </Button>
                  </TD>
                </TR>
              ))}</TBody>
            </Table>
            <div className="flex items-center justify-between border-t border-border px-4 py-2 text-[11px] text-muted-foreground">
              <span>{reports.data.total} reports</span>
              <div className="flex gap-1">
                <Button size="sm" variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
                <Button size="sm" variant="ghost" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>Next</Button>
              </div>
            </div>
          </>
        ) : null}
      </Card>

      <Card>
        <CardHeader><CardTitle>Report contents</CardTitle><CardDescription>Every generated report states that a completed assessment does not guarantee security.</CardDescription></CardHeader>
        <CardContent className="grid gap-2 text-[11px] text-muted sm:grid-cols-2 lg:grid-cols-4">
          {["Organization and project", "Assessment date and scope", "Engines actually used", "Executive summary", "Asset inventory", "Severity breakdown", "Critical findings with evidence refs", "Remediation guidance", "Limitations and status", "Security disclaimer", "Report checksum", "No fabricated findings"].map((item) => (
            <p key={item} className="rounded border border-border bg-[#060d18] px-2.5 py-1.5">{item}</p>
          ))}
        </CardContent>
      </Card>

      <Dialog
        open={open}
        onOpenChange={setOpen}
        title="Generate report"
        description="Only completed assessments can be reported. CSV and JSON are data exports; PDF is the executive-ready document."
        footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button disabled={!assessmentId} loading={generate.isPending} onClick={() => generate.mutate()}>Generate</Button></>}
      >
        <div className="space-y-3">
          <Field label="Completed assessment" required>
            <Select value={assessmentId} onChange={(event) => setAssessmentId(event.target.value)}>
              <option value="">Select an assessment</option>
              {assessments.data?.items.map((assessment) => <option key={assessment.id} value={assessment.id}>{assessment.name} · {formatDate(assessment.finished_at, false)}</option>)}
            </Select>
          </Field>
          <Field label="Format"><Select value={format} onChange={(event) => setFormat(event.target.value)}>{["pdf", "csv", "json"].map((value) => <option key={value} value={value}>{value.toUpperCase()}</option>)}</Select></Field>
          {assessments.data?.items.length === 0 ? <p className="text-[11px] text-amber-300">No completed assessments yet. Finish an assessment first.</p> : null}
        </div>
      </Dialog>
    </div>
  );
}
