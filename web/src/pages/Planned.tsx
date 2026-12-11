export default function Planned({ title, blurb }: { title: string; blurb: string }) {
  return (
    <section>
      <h1>{title}</h1>
      <p className="muted">{blurb}</p>
      <p className="notice">This screen arrives in a later MVP milestone. The scan already collects the data it needs.</p>
    </section>
  );
}
