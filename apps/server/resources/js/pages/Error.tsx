import { Head, Link } from '@inertiajs/react';
import { BrandMark, BrandWordmark } from '../components/Icons';

export default function Error({ status }: { status?: number }) {
  return (
    <div className="centered-screen">
      <Head title="Something went wrong" />
      <div className="auth-card">
        <Link href="/home" className="auth-brand" aria-label="Agent Chat home">
          <BrandMark size={28} />
          <BrandWordmark height={19} />
        </Link>
        <h1 style={{ fontSize: 22, fontWeight: 650, letterSpacing: '-0.03em' }}>
          {status === 404 ? 'Page not found' : 'Something went wrong'}
        </h1>
        <p className="muted">
          {status === 404
            ? 'The page you requested does not exist on this server.'
            : 'An unexpected error occurred while loading this page.'}
        </p>
        <div>
          <Link href="/" className="btn">
            Back to shared sessions
          </Link>
        </div>
      </div>
    </div>
  );
}
