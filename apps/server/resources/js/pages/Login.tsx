import { Head, useForm } from '@inertiajs/react';
import type { FormEvent } from 'react';

export default function Login() {
  const form = useForm({ email: '', password: '' });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    form.post('/login');
  };
  return (
    <div className="centered">
      <Head title="Sign in" />
      <form className="card" onSubmit={submit}>
        <h1>Sign in</h1>
        <label>
          Email or handle
          <input value={form.data.email} onChange={(e) => form.setData('email', e.target.value)} autoComplete="username" />
        </label>
        {form.errors.email && <p className="error">{form.errors.email}</p>}
        <label>
          Password
          <input
            type="password"
            value={form.data.password}
            onChange={(e) => form.setData('password', e.target.value)}
            autoComplete="current-password"
          />
        </label>
        <button type="submit" className="button" disabled={form.processing}>
          Sign in
        </button>
      </form>
    </div>
  );
}
