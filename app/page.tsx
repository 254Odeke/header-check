import Checker from "./checker";

export default function Home() {
  return (
    <main>
      <header>
        <h1>Header Check</h1>
        <p>
          Paste a site&apos;s HTTP response headers to see which browser protections are missing and the line that
          adds each one. The check runs in your browser, so nothing you paste is sent anywhere.
        </p>
      </header>
      <Checker />
      <footer>
        Made by <a href="https://254odeke.github.io">Daniel Odeke</a>.{" "}
        <a href="https://github.com/254Odeke/header-check">Read the code</a>
      </footer>
    </main>
  );
}
