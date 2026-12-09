import { Head, Link } from '@inertiajs/react';

export default function Error({ status }: { status?: number }) {
  return (
    <div className="centered">
      <Head title="Something went wrong" />
      <div className="card">
        <h1>{status === 404 ? 'Page not found' : 'Something went wrong'}</h1>
        <Link href="/">Back to overview</Link>
      </div>
    </div>
  );
}
