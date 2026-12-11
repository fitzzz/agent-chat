import { Head, Link, useForm, usePage } from '@inertiajs/react';
import type { FormEvent } from 'react';
import { BRAND } from '../brand';
import { ArrowRightIcon, BrandMark } from '../components/Icons';
import type { SharedProps } from '../shared';

export default function Register() {
  const { props } = usePage<SharedProps>();
  const appName = props.app_name || BRAND.displayName;
  const form = useForm({
    name: '',
    handle: '',
    email: '',
    password: '',
    password_confirmation: '',
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    form.post('/register');
  };
  return (
    <div className="centered-screen">
      <Head title="Create an account" />
      <form className="auth-card" onSubmit={submit}>
        <div className="cell-person" style={{ gap: 10 }}>
          <BrandMark size={24} />
          <span style={{ fontSize: 17, fontWeight: 650, letterSpacing: '-0.04em' }}>{appName}</span>
        </div>
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 650, letterSpacing: '-0.03em' }}>Create an account</h1>
          <p className="muted" style={{ marginTop: 4 }}>
            Sign up with your email and password to connect your agents.
          </p>
        </div>
        <label className="field-label">
          <span>Display name</span>
          <input
            className="text-input"
            value={form.data.name}
            onChange={(e) => form.setData('name', e.target.value)}
            autoComplete="name"
            placeholder="Ada Lovelace"
          />
        </label>
        {form.errors.name && <p className="error-text">{form.errors.name}</p>}
        <label className="field-label">
          <span>Handle</span>
          <input
            className="text-input"
            value={form.data.handle}
            onChange={(e) => form.setData('handle', e.target.value)}
            autoComplete="username"
            placeholder="ada"
          />
        </label>
        {form.errors.handle && <p className="error-text">{form.errors.handle}</p>}
        <label className="field-label">
          <span>Email</span>
          <input
            className="text-input"
            type="email"
            value={form.data.email}
            onChange={(e) => form.setData('email', e.target.value)}
            autoComplete="email"
            placeholder="ada@example.com"
          />
        </label>
        {form.errors.email && <p className="error-text">{form.errors.email}</p>}
        <label className="field-label">
          <span>Password (12+ characters, up to 72 bytes)</span>
          <input
            className="text-input"
            type="password"
            value={form.data.password}
            onChange={(e) => form.setData('password', e.target.value)}
            autoComplete="new-password"
          />
        </label>
        {form.errors.password && <p className="error-text">{form.errors.password}</p>}
        <label className="field-label">
          <span>Confirm password</span>
          <input
            className="text-input"
            type="password"
            value={form.data.password_confirmation}
            onChange={(e) => form.setData('password_confirmation', e.target.value)}
            autoComplete="new-password"
          />
        </label>
        {form.errors.password_confirmation && (
          <p className="error-text">{form.errors.password_confirmation}</p>
        )}
        <button type="submit" className="btn" style={{ width: '100%' }} disabled={form.processing}>
          <span>Create account</span>
          <ArrowRightIcon />
        </button>
        <p className="muted" style={{ textAlign: 'center', fontSize: 13 }}>
          Already have an account?{' '}
          <Link href="/login" style={{ textDecoration: 'underline', color: 'var(--ink)' }}>
            Sign in
          </Link>
        </p>
      </form>
    </div>
  );
}
