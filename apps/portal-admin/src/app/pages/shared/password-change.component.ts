import { Component, EventEmitter, Input, OnChanges, Output, SimpleChanges } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { AppResponse } from '../../services/admin-api.service';

export type PasswordChangePayload = {
  password: string;
  temporary: boolean;
  policyAppCode: string | null;
};

@Component({
  standalone: true,
  selector: 'app-password-change',
  imports: [FormsModule],
  template: `
    <div class="row gap" style="margin-top: 10px;">
      <input
        class="input"
        name="password"
        type="password"
        autocomplete="new-password"
        aria-label="Nueva contraseña"
        [(ngModel)]="password"
        [ngModelOptions]="{ standalone: true }"
        placeholder="Nueva contraseña"
        minlength="8"
      />
      <button class="btn secondary" type="button" (click)="submit()" [disabled]="isDisabled()">
        Cambiar contraseña
      </button>
    </div>
    <div class="toggle-row wrap">
      <label class="row gap small toggle-label">
        <span>Contraseña temporal</span>
        <span class="toggle">
          <input type="checkbox" [(ngModel)]="temporary" [ngModelOptions]="{ standalone: true }" />
          <span class="toggle-slider"></span>
        </span>
      </label>
      @if (showPolicySelect) {
        <label class="inline-select no-label">
          <select
            class="select"
            aria-label="Aplicación cuya política de contraseñas se aplica"
            [(ngModel)]="selectedPolicyAppCode"
            [ngModelOptions]="{ standalone: true }"
          >
            <option value="">Política de contraseñas: global</option>
            @for (app of policyOptions; track app.code) {
              <option [value]="app.code">{{ app.code }}</option>
            }
          </select>
        </label>
      }
    </div>
  `,
  styles: [
    `
      :host {
        display: block;
      }
      .row {
        display: flex;
        align-items: center;
      }
      .row.gap {
        gap: 10px;
      }
      .toggle-row {
        display: flex;
        gap: 14px;
        flex-wrap: wrap;
        align-items: flex-start;
        margin: 6px 0 10px 0;
      }
      .inline-select {
        min-width: 220px;
        margin-top: -2px;
      }
    `,
  ],
})
export class PasswordChangeComponent implements OnChanges {
  @Input() busy = false;
  @Input() disabled = false;
  @Input() showPolicySelect = false;
  @Input() policyOptions: AppResponse[] = [];
  @Input() policyAppCode: string | null = null;

  @Output() submitChange = new EventEmitter<PasswordChangePayload>();

  password = '';
  temporary = true;
  selectedPolicyAppCode = '';

  ngOnChanges(changes: SimpleChanges): void {
    if (changes['policyAppCode']) {
      this.selectedPolicyAppCode = this.policyAppCode ?? '';
    }
  }

  submit(): void {
    if (this.isDisabled()) return;
    const value = this.password;
    if (!value) return;
    if (this.showPolicySelect && !this.selectedPolicyAppCode) return;
    this.submitChange.emit({
      password: value,
      temporary: this.temporary,
      policyAppCode: this.getPolicyAppCode(),
    });
  }

  reset(): void {
    this.password = '';
    this.temporary = true;
  }

  isDisabled(): boolean {
    return (
      this.disabled ||
      this.busy ||
      !this.password ||
      (this.showPolicySelect && !this.selectedPolicyAppCode)
    );
  }

  private getPolicyAppCode(): string | null {
    if (this.showPolicySelect) {
      return this.selectedPolicyAppCode ? this.selectedPolicyAppCode : null;
    }
    return this.policyAppCode ?? null;
  }
}
