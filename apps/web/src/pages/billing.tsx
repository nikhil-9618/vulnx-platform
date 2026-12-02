import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, CreditCard, Receipt, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Invoice, Plan, Subscription } from "@/lib/types";
import { formatDate, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Dialog, PageHeader, Progress, Table, TBody, TD, TH, THead, TR, SuccessNote } from "@/components/ui";

const INR = new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR", maximumFractionDigits: 0 });

export function BillingPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [selected, setSelected] = useState<Plan | null>(null);
  const [checkoutMessage, setCheckoutMessage] = useState<string | null>(null);

  const plans = useQuery({ queryKey: ["plans"], queryFn: () => api.get<Plan[]>("/billing/plans") });
  const subscription = useQuery({ queryKey: ["subscription"], queryFn: () => api.get<Subscription>("/billing/subscription") });
  const invoices = useQuery({ queryKey: ["invoices"], queryFn: () => api.get<Invoice[]>("/billing/invoices") });

  const checkout = useMutation({
    mutationFn: (planCode: string) => api.post<{ provider: string; amount_inr: number; message: string; order_id: string | null; key_id: string | null }>("/billing/checkout", { plan_code: planCode }),
    onSuccess: (result) => {
      setCheckoutMessage(result.message || "Checkout created. Complete payment with the provider; the plan activates only after server-side verification.");
    },
    onError: (error) => setCheckoutMessage(error instanceof ApiError ? error.message : "Could not start checkout."),
  });
  const cancel = useMutation({
    mutationFn: () => api.post<Subscription>("/billing/cancel"),
    onSuccess: () => {
      toast.success("Cancellation scheduled", { description: "The plan remains active until the end of the current period." });
      void queryClient.invalidateQueries({ queryKey: ["subscription"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not cancel subscription"),
  });

  if (plans.isLoading || subscription.isLoading) return <PageLoader message="Loading billing" />;
  if (plans.error || subscription.error) return <PageError error={plans.error ?? subscription.error} />;
  const current = subscription.data;
  const activePlan = plans.data?.find((plan) => plan.code === current?.plan_code);

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Commercial"
        title="Billing &amp; subscription"
        description="Plans limit monthly assessments, seats and organizations. Paid plans activate only from verified server-side payment events."
      />

      {current ? (
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Current plan: {current.plan_name}</CardTitle>
              <CardDescription>
                {titleCase(current.status)} · {current.provider} · renews {current.current_period_end ? formatDate(current.current_period_end, false) : "—"}
                {current.cancel_at_period_end ? " · cancels at period end" : ""}
              </CardDescription>
            </div>
            {can("billing:manage") && current.plan_code !== "free" && !current.cancel_at_period_end ? (
              <Button size="sm" variant="outline" onClick={() => cancel.mutate()} loading={cancel.isPending}>Cancel subscription</Button>
            ) : null}
          </CardHeader>
          <CardContent className="grid gap-4 sm:grid-cols-2">
            <div>
              <div className="flex justify-between text-[11px]"><span className="text-muted-foreground">Assessments this month</span><span className="tabular-nums">{current.scans_used} / {current.scan_quota}</span></div>
              <Progress value={current.scan_quota ? (current.scans_used / current.scan_quota) * 100 : 0} className="mt-1.5" />
            </div>
            <div>
              <div className="flex justify-between text-[11px]"><span className="text-muted-foreground">Seats</span><span className="tabular-nums">{current.seats_used} / {current.seat_limit}</span></div>
              <Progress value={current.seat_limit ? (current.seats_used / current.seat_limit) * 100 : 0} className="mt-1.5" />
            </div>
          </CardContent>
        </Card>
      ) : null}

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        {plans.data?.map((plan) => {
          const isCurrent = plan.code === current?.plan_code;
          return (
            <Card key={plan.code} className={isCurrent ? "border-primary/50 p-4" : "p-4"}>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="text-sm font-semibold">{plan.name}</p>
                  <p className="mt-1 text-xl font-semibold">{plan.price_inr_monthly === 0 ? "Free" : INR.format(plan.price_inr_monthly)}<span className="text-[10px] font-normal text-muted-foreground">/mo</span></p>
                </div>
                {isCurrent ? <Badge className="border-primary/40 bg-primary/10 text-primary">Current</Badge> : null}
              </div>
              <p className="mt-2 text-[11px] text-muted-foreground">{plan.scan_quota_monthly.toLocaleString()} assessments/month · {plan.seat_limit} seats</p>
              <ul className="mt-3 space-y-1.5 border-t border-border pt-2.5">
                {plan.features.slice(0, 6).map((feature) => (
                  <li key={feature} className="flex items-start gap-1.5 text-[11px] text-muted"><Check className="mt-0.5 h-3 w-3 shrink-0 text-emerald-400" /> {feature}</li>
                ))}
              </ul>
              {can("billing:manage") && !isCurrent ? (
                <Button size="sm" className="mt-3 w-full" variant={plan.price_inr_monthly === 0 ? "outline" : "default"} loading={checkout.isPending && selected?.code === plan.code} onClick={() => { setSelected(plan); setCheckoutMessage(null); checkout.mutate(plan.code); }}>
                  {plan.price_inr_monthly === 0 ? "Downgrade to Free" : `Choose ${plan.name}`}
                </Button>
              ) : null}
            </Card>
          );
        })}
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <Card>
          <CardHeader><CardTitle>Invoices</CardTitle><CardDescription>Invoices are created from verified provider events. Card data never reaches VulnX.</CardDescription></CardHeader>
          {invoices.data?.length ? (
            <Table>
              <THead><TR><TH>Invoice</TH><TH>Amount</TH><TH>Status</TH><TH>Issued</TH><TH /></TR></THead>
              <TBody>{invoices.data.map((invoice) => (
                <TR key={invoice.id}>
                  <TD className="font-mono text-[10px]">{invoice.provider_invoice_id}</TD>
                  <TD className="text-xs tabular-nums">{INR.format(invoice.amount_inr)}</TD>
                  <TD><span className="text-[10px] uppercase text-muted">{invoice.status}</span></TD>
                  <TD className="text-[10px] text-muted-foreground">{formatDate(invoice.issued_at, false)}</TD>
                  <TD>{invoice.hosted_url ? <a href={invoice.hosted_url} target="_blank" rel="noreferrer" className="text-[10px] text-primary">Open</a> : null}</TD>
                </TR>
              ))}</TBody>
            </Table>
          ) : <p className="px-5 py-8 text-center text-xs text-muted-foreground">No invoices yet. The free plan does not generate invoices.</p>}
        </Card>

        <Card>
          <CardHeader><CardTitle>Payment security</CardTitle><CardDescription>How activation works.</CardDescription></CardHeader>
          <CardContent className="space-y-2.5 text-[11px] text-muted">
            <p className="flex items-start gap-2"><ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" /> Plan changes are applied only by the verified payment webhook with an HMAC signature.</p>
            <p className="flex items-start gap-2"><CreditCard className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" /> Razorpay Checkout is the configured Indian-market provider; keys are server-side environment values.</p>
            <p className="flex items-start gap-2"><Receipt className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" /> No card number, CVV or full payment instrument is stored in the VulnX database.</p>
            {activePlan ? <SuccessNote>Current entitlement: {activePlan.scan_quota_monthly.toLocaleString()} assessments per month, {activePlan.seat_limit} seats.</SuccessNote> : null}
          </CardContent>
        </Card>
      </div>

      <Dialog open={Boolean(checkoutMessage) || checkout.isPending} onOpenChange={(open) => { if (!open) { setCheckoutMessage(null); setSelected(null); } }} title={`Upgrade to ${selected?.name ?? "plan"}`} description="A hosted checkout session is created server-side." footer={<Button onClick={() => { setCheckoutMessage(null); setSelected(null); }}>Close</Button>}>
        {checkout.isPending ? <PageLoader message="Creating checkout" /> : (
          <div className="space-y-3 text-sm text-muted">
            <p>{checkoutMessage}</p>
            {selected && selected.price_inr_monthly > 0 ? <p className="text-[11px] text-muted-foreground">Amount: {INR.format(selected.price_inr_monthly)} per month. Your plan changes only after the provider confirms payment via a signed webhook.</p> : null}
            <p className="text-[10px] text-muted-foreground">If online payments are not configured in this environment, the API explains what is missing instead of granting access.</p>
          </div>
        )}
      </Dialog>
    </div>
  );
}
