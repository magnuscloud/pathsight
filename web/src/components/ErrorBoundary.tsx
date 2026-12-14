import { Component, type ReactNode } from "react";

// A crash on one screen shows a message with the reason, never a blank page.
export default class ErrorBoundary extends Component<{ children: ReactNode }, { error?: Error }> {
  state: { error?: Error } = {};
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (this.state.error) {
      return (
        <section>
          <h1>Something went wrong on this page</h1>
          <p className="notice warn">{this.state.error.message}</p>
          <p className="muted">The rest of PathSight still works. Use the menu to go to another page, or open Diagnostics and quote the message.</p>
        </section>
      );
    }
    return this.props.children;
  }
}
