import Link from "next/link";

export default function NotFound() {
  return (
    <main>
      <h1>Page Not Found</h1>
      <p>
        <Link href="/">Go to Header Check</Link>
      </p>
    </main>
  );
}
