import { useEffect, useState } from "react";
import { Link, Navigate, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { toast } from "sonner";
import { CheckCircle2, KeyRound, MailCheck, ShieldAlert } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { AuthShell } from "@/components/layout";
import { Button, Card, Field, Input, Spinner, SuccessNote } from "@/components/ui";

const passwordSchema = z
  .string()
  .min(12, "Use at least 12 characters")
  .refine((value) => [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((pattern) => pattern.test(value)).length >= 3, {
    message: "Use at least three character classes (lowercase, uppercase, digit, symbol)",
  });

function ErrorNote({ message }: { message?: string | null }) {
  if (!message) return null;
  return (
    <div role="alert" className="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300">
      {message}
    </div>
  );
}

const loginSchema = z.object({
  email: z.string().min(1, "Email is required").email("Enter a valid email"),
  password: z.string().min(1, "Password is required"),
});
type LoginForm = z.infer<typeof loginSchema>;

export function LoginPage() {
  const { login, verifyMfa, authenticated, loading } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [params] = useSearchParams();
  const next = params.get("next") || (location.state as { from?: string } | null)?.from || "/";
  const [error, setError] = useState<string | null>(null);
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginForm>({ resolver: zodResolver(loginSchema) });

  if (loading) return <AuthShell title="Signing you in"><Spinner /></AuthShell>;
  if (authenticated && !challenge) return <Navigate to={next} replace />;

  const onSubmit = async (values: LoginForm) => {
    setError(null);
    setSubmitting(true);
    try {
      const result = await login(values.email, values.password);
      if (result.mfaRequired && result.challengeToken) {
        setChallenge(result.challengeToken);
      } else {
        navigate(next, { replace: true });
      }
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Sign in failed. Try again.");
    } finally {
      setSubmitting(false);
    }
  };

  const submitMfa = async () => {
    if (!challenge) return;
    setError(null);
    setSubmitting(true);
    try {
      await verifyMfa(challenge, code.trim());
      navigate(next, { replace: true });
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Verification failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell title="Sign in to VulnX" subtitle="Use your work email. Sessions rotate automatically; MFA is supported.">
      {challenge ? (
        <div className="space-y-4">
          <div className="rounded-md border border-primary/30 bg-primary/5 p-3 text-xs text-muted">
            Enter the 6-digit code from your authenticator app, or one of your recovery codes.
          </div>
          <Field label="Authentication code" required>
            <Input value={code} onChange={(event) => setCode(event.target.value)} inputMode="numeric" autoComplete="one-time-code" autoFocus maxLength={12} />
          </Field>
          <ErrorNote message={error} />
          <Button className="w-full" onClick={submitMfa} loading={submitting} disabled={code.trim().length < 6}>
            <KeyRound className="h-4 w-4" /> Verify and continue
          </Button>
          <Button variant="ghost" className="w-full" onClick={() => setChallenge(null)}>
            Use a different account
          </Button>
        </div>
      ) : (
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4" noValidate>
          <Field label="Work email" error={errors.email?.message} required>
            <Input type="email" autoComplete="email" placeholder="you@company.com" {...register("email")} />
          </Field>
          <Field label="Password" error={errors.password?.message} required>
            <Input type="password" autoComplete="current-password" placeholder="••••••••••••" {...register("password")} />
          </Field>
          <ErrorNote message={error} />
          <Button type="submit" className="w-full" loading={submitting}>
            Sign in
          </Button>
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <Link to="/forgot-password" className="text-primary no-underline hover:underline">
              Forgot password?
            </Link>
            <Link to="/register" className="text-primary no-underline hover:underline">
              Create an account
            </Link>
          </div>
        </form>
      )}
    </AuthShell>
  );
}

const registerSchema = z.object({
  full_name: z.string().min(2, "Enter your full name").max(120),
  email: z.string().email("Enter a valid email"),
  password: passwordSchema,
  organization_name: z.string().max(120).optional(),
});
type RegisterForm = z.infer<typeof registerSchema>;

export function RegisterPage() {
  const { register: registerUser, authenticated, loading } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<RegisterForm>({ resolver: zodResolver(registerSchema) });

  if (loading) return <AuthShell title="Preparing your workspace"><Spinner /></AuthShell>;
  if (authenticated) return <Navigate to="/" replace />;

  const onSubmit = async (values: RegisterForm) => {
    setError(null);
    setSubmitting(true);
    try {
      await registerUser(values);
      toast.success("Workspace created", { description: "Verify your email to unlock invitations and notifications." });
      navigate("/", { replace: true });
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Registration failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell title="Create your VulnX workspace" subtitle="Start with the free plan. No card required.">
      <form onSubmit={handleSubmit(onSubmit)} className="space-y-4" noValidate>
        <Field label="Full name" error={errors.full_name?.message} required>
          <Input autoComplete="name" placeholder="Ada Lovelace" {...register("full_name")} />
        </Field>
        <Field label="Work email" error={errors.email?.message} required>
          <Input type="email" autoComplete="email" placeholder="you@company.com" {...register("email")} />
        </Field>
        <Field label="Workspace name" hint="You can create more organizations later." error={errors.organization_name?.message}>
          <Input placeholder="Acme Security" {...register("organization_name")} />
        </Field>
        <Field label="Password" hint="Minimum 12 characters with three character classes." error={errors.password?.message} required>
          <Input type="password" autoComplete="new-password" {...register("password")} />
        </Field>
        <ErrorNote message={error} />
        <Button type="submit" className="w-full" loading={submitting}>
          Create account
        </Button>
        <p className="text-center text-xs text-muted-foreground">
          Already have an account?{" "}
          <Link to="/login" className="text-primary no-underline hover:underline">
            Sign in
          </Link>
        </p>
      </form>
    </AuthShell>
  );
}

export function VerifyEmailPage() {
  const [params] = useSearchParams();
  const { authenticated, user, refresh } = useAuth();
  const token = params.get("token") ?? "";
  const [state, setState] = useState<"idle" | "working" | "done" | "error">("idle");
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (!token || !authenticated || user?.is_email_verified) return;
    let cancelled = false;
    setState("working");
    api
      .post("/auth/email/verify", { token })
      .then(async () => {
        if (cancelled) return;
        await refresh();
        setState("done");
      })
      .catch((error) => {
        if (cancelled) return;
        setState("error");
        setMessage(error instanceof Error ? error.message : "Verification failed");
      });
    return () => {
      cancelled = true;
    };
  }, [token, authenticated, user?.is_email_verified, refresh]);

  return (
    <AuthShell title="Email verification" subtitle="We confirm your address before enabling invitations and security alerts.">
      <Card className="p-5">
        {!token ? <ErrorNote message="This link is missing its verification token." /> : null}
        {!authenticated ? (
          <div className="space-y-3 text-sm text-muted">
            <p>Sign in to the account this address belongs to, then reopen the link.</p>
            <Link to={`/login?next=${encodeURIComponent(`/verify-email?token=${token}`)}`}>
              <Button className="w-full">Sign in</Button>
            </Link>
          </div>
        ) : null}
        {authenticated && user?.is_email_verified ? (
          <div className="space-y-3">
            <SuccessNote>Your email address is verified.</SuccessNote>
            <Link to="/"><Button className="w-full">Go to dashboard</Button></Link>
          </div>
        ) : null}
        {state === "working" ? <Spinner label="Verifying" /> : null}
        {state === "done" ? (
          <div className="space-y-3">
            <SuccessNote>Email verified. Security notifications can now reach you.</SuccessNote>
            <Link to="/"><Button className="w-full">Continue</Button></Link>
          </div>
        ) : null}
        {state === "error" ? <ErrorNote message={message} /> : null}
      </Card>
    </AuthShell>
  );
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [loading, setLoading] = useState(false);
  return (
    <AuthShell title="Reset your password" subtitle="We send a single-use link that expires in one hour.">
      {sent ? (
        <Card className="space-y-3 p-5 text-sm text-muted">
          <MailCheck className="h-6 w-6 text-emerald-400" />
          <p>If an account exists for {email}, a reset link is on its way. Check your inbox and spam folder.</p>
          <Link to="/login" className="text-primary no-underline hover:underline">Back to sign in</Link>
        </Card>
      ) : (
        <form
          className="space-y-4"
          onSubmit={async (event) => {
            event.preventDefault();
            setLoading(true);
            try {
              await api.post("/auth/password/forgot", { email });
              setSent(true);
            } catch {
              setSent(true);
            } finally {
              setLoading(false);
            }
          }}
        >
          <Field label="Work email" required>
            <Input type="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
          </Field>
          <Button type="submit" className="w-full" loading={loading}>Send reset link</Button>
          <p className="text-center text-xs text-muted-foreground">
            <Link to="/login" className="text-primary no-underline hover:underline">Back to sign in</Link>
          </p>
        </form>
      )}
    </AuthShell>
  );
}

export function ResetPasswordPage() {
  const [params] = useSearchParams();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [loading, setLoading] = useState(false);
  const token = params.get("token") ?? "";
  return (
    <AuthShell title="Choose a new password" subtitle="Resetting your password signs out every existing session.">
      {done ? (
        <div className="space-y-3">
          <SuccessNote>Password updated. Sign in with your new credentials.</SuccessNote>
          <Link to="/login"><Button className="w-full">Sign in</Button></Link>
        </div>
      ) : (
        <form
          className="space-y-4"
          onSubmit={async (event) => {
            event.preventDefault();
            setError(null);
            setLoading(true);
            try {
              await api.post("/auth/password/reset", { token, new_password: password });
              setDone(true);
            } catch (caught) {
              setError(caught instanceof ApiError ? caught.message : "Could not reset password.");
            } finally {
              setLoading(false);
            }
          }}
        >
          {!token ? <ErrorNote message="The reset link is missing its token." /> : null}
          <Field label="New password" hint="At least 12 characters with three character classes." required>
            <Input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="new-password" />
          </Field>
          <ErrorNote message={error} />
          <Button type="submit" className="w-full" loading={loading} disabled={!token || password.length < 12}>
            Update password
          </Button>
        </form>
      )}
    </AuthShell>
  );
}

export function AcceptInvitePage() {
  const [params] = useSearchParams();
  const { authenticated, refresh } = useAuth();
  const navigate = useNavigate();
  const token = params.get("token") ?? "";
  const [state, setState] = useState<"ready" | "working" | "done" | "error">("ready");
  const [message, setMessage] = useState("");

  if (!token) {
    return (
      <AuthShell title="Invitation">
        <ErrorNote message="This invitation link is incomplete. Ask the workspace owner for a new invite." />
      </AuthShell>
    );
  }
  if (!authenticated) {
    return (
      <AuthShell title="Join the workspace" subtitle="Sign in or create an account with the email address that was invited.">
        <div className="space-y-3">
          <Link to={`/login?next=${encodeURIComponent(`/accept-invite?token=${token}`)}`}>
            <Button className="w-full">Sign in</Button>
          </Link>
          <Link to={`/register?next=${encodeURIComponent(`/accept-invite?token=${token}`)}`}>
            <Button variant="outline" className="w-full">Create an account</Button>
          </Link>
        </div>
      </AuthShell>
    );
  }

  return (
    <AuthShell title="Join the workspace" subtitle="Your role and project access are set by the inviter.">
      <Card className="space-y-3 p-5">
        {state === "done" ? (
          <SuccessNote>Invitation accepted. The workspace is now available in your organization switcher.</SuccessNote>
        ) : (
          <p className="text-sm text-muted">Accepting adds this workspace to your account. You can belong to multiple organizations.</p>
        )}
        {state === "error" ? <ErrorNote message={message} /> : null}
        {state === "done" ? (
          <Button className="w-full" onClick={() => navigate("/")}>Go to dashboard</Button>
        ) : (
          <Button
            className="w-full"
            loading={state === "working"}
            onClick={async () => {
              setState("working");
              try {
                await api.post("/invitations/accept", { token });
                await refresh();
                setState("done");
              } catch (caught) {
                setState("error");
                setMessage(caught instanceof ApiError ? caught.message : "Could not accept invitation.");
              }
            }}
          >
            Accept invitation
          </Button>
        )}
      </Card>
    </AuthShell>
  );
}

export function NotFoundPage() {
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center gap-3 text-center">
      <ShieldAlert className="h-10 w-10 text-muted-foreground" aria-hidden />
      <h1 className="text-2xl font-semibold">Page not found</h1>
      <p className="text-sm text-muted-foreground">The page you requested does not exist or you no longer have access.</p>
      <Link to="/"><Button variant="outline">Back to dashboard</Button></Link>
      <p className="mt-4 flex items-center gap-1 text-[11px] text-muted-foreground"><CheckCircle2 className="h-3 w-3" /> Access is checked on the server, not just in the browser.</p>
    </div>
  );
}
