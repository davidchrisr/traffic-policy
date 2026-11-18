// Full-index refresh intent survives a cancelled or failed refresh batch.
export class RequestIndexRefresh {
  private pending = false;

  request(required: boolean): boolean {
    if (required) this.pending = true;

    return this.pending;
  }

  installed(): void {
    this.pending = false;
  }
}
