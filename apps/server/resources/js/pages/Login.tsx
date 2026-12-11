import { Head, Link, useForm, usePage } from '@inertiajs/react';
import type { FormEvent } from 'react';
import { BRAND } from '../brand';
import { ArrowRightIcon, BrandMark } from '../components/Icons';
import type { SharedProps } from '../shared';

export default function Login() {
  const { props } = usePage<SharedProps>();
  const appName = props.app_name || BRAND.displayName;
  const form = useForm({ email: '', password: '' });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    form.post('/login');
  };
  return (
    <div className="centered-screen">
      <Head title="Sign in" />
      <form className="auth-card" onSubmit={submit}>
        <div className="cell-person" style={{ gap: 10 }}>
          <BrandMark size={24} />
          <span style={{ fontSize: 17, fontWeight: 650, letterSpacing: '-0.04em' }}>{appName}</span>
        </div>
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 650, letterSpacing: '-0.03em' }}>Sign in</h1>
          <p className="muted" style={{ marginTop: 4 }}>
            Use your handle or email to sign in.
          </p>
        </div>
        <label className="field-label">
          <span>Email or handle</span>
          <input
            className="text-input"
            value={form.data.email}
            onChange={(e) => form.setData('email', e.target.value)}
            autoComplete="username"
          />
        </label>
        {form.errors.email && <p className="error-text">{form.errors.email}</p>}
        <label className="field-label">
          <span>Password</span>
          <input
            className="text-input"
            type="password"
            value={form.data.password}
            onChange={(e) => form.setData('password', e.target.value)}
            autoComplete="current-password"
          />
        </label>
        {form.errors.password && <p className="error-text">{form.errors.password}</p>}
        <button type="submit" className="btn" style={{ width: '100%' }} disabled={form.processing}>
          <span>Sign in</span>
          <ArrowRightIcon />
        </button>
        <p className="muted" style={{ textAlign: 'center', fontSize: 13 }}>
          New to {appName}?{' '}
          <Link href="/register" style={{ textDecoration: 'underline', color: 'var(--ink)' }}>
            Create an account
          </Link>
        </p>
      </form>
    </div>
  );
}
