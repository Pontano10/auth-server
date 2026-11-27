import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { humanizeError, recoveryError } from '../../utils/humanize-error';
import { CommonModule } from '@angular/common';
import { Component, computed, inject, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router } from '@angular/router';
import { map } from 'rxjs';
import { FormsModule } from '@angular/forms';
import {
  AdminApiService,
  CoordinateCardPolicyResponse,
  CoordinateCardPolicyUpdateRequest,
  GlobalSecurityPolicyResponse,
  GlobalSecurityPolicyUpdateRequest,
  KeyCreateRequest,
  KeyResponse,
} from '../../services/admin-api.service';

import { AsvsPanelComponent } from '../shared/asvs-panel.component';
import { EmailLoginScopesComponent } from './email-login-scopes.component';
import { SessionSecurityPanelComponent } from '../shared/session-security-panel.component';
import { ScopeLadderComponent } from '../shared/scope-ladder.component';

@Component({
  standalone: true,
  selector: 'app-global-security-page',
  imports: [
    CommonModule,
    FormsModule,
    SessionSecurityPanelComponent,
    AsvsPanelComponent,
    EmailLoginScopesComponent,
    ScopeLadderComponent,
  ],
  template: `
    <section class="wrapper">
      <header class="header">
        <div>
          <p class="eyebrow">Seguridad</p>
          <h1>Política global</h1>
          <p class="muted">
            Valores por defecto de todo el sistema y topes que ninguna aplicación ni cliente puede
            rebasar. La contraseña es única por persona, así que sus reglas solo se fijan aquí.
          </p>
        </div>
        <div class="row gap">
          <button class="btn secondary" type="button" (click)="load()" [disabled]="busy()">
            Recargar
          </button>
          @if (tab() === 'access' || tab() === 'password') {
            <button
              class="btn primary"
              type="button"
              (click)="save()"
              [disabled]="busy() || !model()"
            >
              Guardar
            </button>
          }
        </div>
      </header>

      <app-scope-ladder here="GLOBAL" />

      <nav class="subtabs" aria-label="Secciones de seguridad">
        @for (t of tabs; track t.id) {
          <button
            type="button"
            class="subtab"
            [class.active]="tab() === t.id"
            [attr.aria-current]="tab() === t.id ? 'page' : null"
            (click)="selectTab(t.id)"
          >
            {{ t.label }}
          </button>
        }
      </nav>

      @if (error()) {
        <p class="alert" role="alert">{{ error() }}</p>
      }

      @if (tab() === 'access' && model(); as m) {
        <div class="card-surface section-box">
          <h3>Intentos fallidos y bloqueos</h3>
          <p class="muted">
            Cuántas veces se puede fallar antes de bloquear la cuenta, y durante cuánto.
          </p>
          <div class="grid-two">
            <label class="field">
              <span>Intentos de contraseña</span>
              <input
                class="input"
                type="number"
                min="1"
                [(ngModel)]="m.maxPwdAttempts"
                name="maxPwdAttempts"
              />
              <small class="muted">Fallos seguidos antes de bloquear.</small>
            </label>
            <label class="field">
              <span>Bloqueo por contraseña (min)</span>
              <input
                class="input"
                type="number"
                min="0"
                [(ngModel)]="m.lockPwdMinutes"
                name="lockPwdMinutes"
              />
              <small class="muted">Minutos que dura el bloqueo.</small>
            </label>
            <label class="field">
              <span>Intentos de MFA</span>
              <input
                class="input"
                type="number"
                min="1"
                [(ngModel)]="m.maxMfaAttempts"
                name="maxMfaAttempts"
              />
              <small class="muted">Fallos seguidos del segundo factor.</small>
            </label>
            <label class="field">
              <span>Bloqueo por MFA (min)</span>
              <input
                class="input"
                type="number"
                min="0"
                [(ngModel)]="m.lockMfaMinutes"
                name="lockMfaMinutes"
              />
              <small class="muted">Minutos que dura el bloqueo.</small>
            </label>
          </div>
        </div>
        <div class="card-surface section-box">
          <h3>Caducidad de contraseñas</h3>
          <p class="muted">
            Cada cuánto se pide cambiarla y cuántas anteriores no se pueden repetir.
          </p>
          <div class="grid-two">
            <label class="field">
              <span>Caducidad (días)</span>
              <input
                class="input"
                type="number"
                min="0"
                [(ngModel)]="m.pwdMaxAgeDays"
                name="pwdMaxAgeDays"
              />
              <small class="muted">0 significa que no caduca.</small>
            </label>
            <label class="field">
              <span>Historial de contraseñas</span>
              <input
                class="input"
                type="number"
                min="0"
                [(ngModel)]="m.pwdHistorySize"
                name="pwdHistorySize"
              />
              <small class="muted"
                >Contraseñas anteriores que no se pueden reutilizar. Es siempre global: la
                contraseña es única por usuario.</small
              >
            </label>
          </div>
        </div>
        <div class="card-surface section-box">
          <h3>Topes para aplicaciones y clientes</h3>
          <p class="muted">
            Ninguna aplicación ni cliente puede salirse de estos límites. Los valores actuales que
            los rebasen se ajustan automáticamente al tope.
          </p>
          <div class="grid-two">
            <label class="field">
              <span>Intentos fallidos: mínimo</span>
              <input
                class="input"
                type="number"
                min="1"
                [(ngModel)]="m.guardrails.attemptsMin"
                name="gAttMin"
              />
            </label>
            <label class="field">
              <span>Intentos fallidos: máximo</span>
              <input
                class="input"
                type="number"
                min="1"
                [(ngModel)]="m.guardrails.attemptsMax"
                name="gAttMax"
              />
            </label>
            <label class="field">
              <span>Bloqueo (min): mínimo</span>
              <input
                class="input"
                type="number"
                min="0"
                [(ngModel)]="m.guardrails.lockMinutesMin"
                name="gLockMin"
              />
            </label>
            <label class="field">
              <span>Bloqueo (min): máximo</span>
              <input
                class="input"
                type="number"
                min="0"
                [(ngModel)]="m.guardrails.lockMinutesMax"
                name="gLockMax"
              />
            </label>
            <label class="field">
              <span>Caducidad máxima (días)</span>
              <input
                class="input"
                type="number"
                min="0"
                [(ngModel)]="m.guardrails.maxAgeDaysCap"
                name="gAgeCap"
              />
              <small class="muted">0 significa sin tope.</small>
            </label>
            <label class="field">
              <span>Exigir MFA en todas las aplicaciones</span>
              <input type="checkbox" [(ngModel)]="m.guardrails.requireMfa" name="gReqMfa" />
            </label>
          </div>
        </div>
        <div class="card-surface section-box">
          <h3>Entrar con un código por correo</h3>
          <label class="field">
            <span>Permitir entrar con un código enviado al correo verificado</span>
            <input type="checkbox" [(ngModel)]="m.emailLoginEnabled" name="emailLogin" />
          </label>
          <small class="muted"
            >Es un factor débil: no sustituye al MFA obligatorio ni vale para
            administradores.</small
          >
          <app-email-login-scopes />
        </div>
        <div class="card-surface section-box">
          <h3>El código por correo como segundo paso</h3>
          <label class="row gap small toggle-label">
            <span>Aceptar el código por correo como segundo factor</span>
            <span class="toggle">
              <input
                type="checkbox"
                [ngModel]="m.emailMfaEnabled"
                (ngModelChange)="setEmailMfa(m, $event, emailMfaBox)"
                #emailMfaBox
                name="emailMfa"
                aria-describedby="email-mfa-help"
              />
              <span class="toggle-slider"></span>
            </span>
          </label>
          <small class="muted" id="email-mfa-help"
            >Para el nivel 3 de ASVS el correo no puede ser un factor. Sin él, quien deba usar MFA
            entra con su app autenticadora o su llave de acceso; quien no tenga ninguna verá un
            aviso para configurarla. Antes de apagarlo, comprueba que las personas ya tienen
            una.</small
          >
          <app-email-login-scopes kind="mfa" />
        </div>
        <div class="card-surface section-box">
          <h3>Contacto</h3>
          <label class="field">
            <span>Email de contacto</span>
            <input
              class="input"
              [(ngModel)]="m.contactEmail"
              name="contactEmail"
              placeholder="Opcional"
            />
          </label>
        </div>
      }

      @if (tab() === 'session') {
        <app-session-security-panel scope="global" />
      }

      @if (tab() === 'asvs') {
        <app-asvs-panel scope="global" />
      }

      @if (tab() === 'password' && model(); as m) {
        <div class="card-surface section-box">
          <h3>Longitud de la contraseña</h3>
          <div class="grid-two">
            <label class="field">
              <span>Longitud mínima</span>
              <input
                class="input"
                type="number"
                min="4"
                [(ngModel)]="m.pwdMinLength"
                name="pwdMinLength"
                aria-describedby="pwd-min-help"
              />
              <small id="pwd-min-help" class="muted"
                >ASVS pide 8 o más. Recomendado: 12–15, y 15 si no hay MFA obligatorio.</small
              >
            </label>
            <label class="field">
              <span>Longitud máxima</span>
              <input
                class="input"
                type="number"
                min="4"
                [(ngModel)]="m.pwdMaxLength"
                name="pwdMaxLength"
              />
            </label>
          </div>
        </div>
        <div class="card-surface section-box">
          <div class="row space">
            <h3>Qué debe contener</h3>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="generateExample()"
                [disabled]="busy()"
              >
                Generar contraseña
              </button>
            </div>
          </div>
          <p id="pwd-composition-help" class="muted small">
            Opcional y desaconsejado. ASVS (requisito 6.2.5) pide <strong>no</strong> obligar a usar
            mayúsculas, números o símbolos: producen contraseñas previsibles como «Verano2026!» y no
            las hacen más seguras. Protege más una longitud mínima alta y rechazar contraseñas
            filtradas, que el servidor ya hace por defecto. Activar cualquiera de estas reglas baja
            el nivel en la pestaña ASVS.
          </p>
          @if (compositionRules(m).length) {
            <p class="composition-warning small" role="status">
              Con «{{ compositionRules(m).join(', ') }}» activado no se cumple el Nivel 1 de ASVS.
              Para subir de nivel, desactívalo y aumenta la longitud mínima.
            </p>
          }
          <div class="grid-two">
            <label class="row gap small toggle-label">
              <span>Requiere mayúscula</span>
              <span class="toggle">
                <input
                  type="checkbox"
                  [(ngModel)]="m.pwdRequireUpper"
                  name="pwdRequireUpper"
                  aria-describedby="pwd-composition-help"
                />
                <span class="toggle-slider"></span>
              </span>
            </label>
            <label class="row gap small toggle-label">
              <span>Requiere minúscula</span>
              <span class="toggle">
                <input
                  type="checkbox"
                  [(ngModel)]="m.pwdRequireLower"
                  name="pwdRequireLower"
                  aria-describedby="pwd-composition-help"
                />
                <span class="toggle-slider"></span>
              </span>
            </label>
            <label class="row gap small toggle-label">
              <span>Requiere número</span>
              <span class="toggle">
                <input
                  type="checkbox"
                  [(ngModel)]="m.pwdRequireDigit"
                  name="pwdRequireDigit"
                  aria-describedby="pwd-composition-help"
                />
                <span class="toggle-slider"></span>
              </span>
            </label>
            <label class="row gap small toggle-label">
              <span>Requiere símbolo</span>
              <span class="toggle">
                <input
                  type="checkbox"
                  [(ngModel)]="m.pwdRequireSymbol"
                  name="pwdRequireSymbol"
                  aria-describedby="pwd-composition-help"
                />
                <span class="toggle-slider"></span>
              </span>
            </label>

            <label class="field span-two">
              <span>Símbolos permitidos</span>
              <input class="input" [(ngModel)]="m.pwdAllowedSymbols" name="pwdAllowedSymbols" />
            </label>

            @if (generated()) {
              <label class="field span-two">
                <span>Ejemplo generado</span>
                <input class="input" [value]="generated()" readonly />
              </label>
            }
          </div>
        </div>
      }

      @if (tab() === 'keys') {
        <div class="card-surface section-box">
          <div class="row space">
            <div>
              <h3>Claves de firma (JWKS)</h3>
              <p class="muted small">
                <code>active</code> firma <code>id_token</code>. <code>published</code> se publica
                en <code>/jwks</code> para validar tokens emitidos.
              </p>
            </div>
            <div class="row gap">
              <button class="btn secondary" type="button" (click)="loadKeys()" [disabled]="busy()">
                Recargar
              </button>
              <button
                class="btn primary"
                type="button"
                (click)="createNewKey()"
                [disabled]="busy()"
              >
                Crear clave
              </button>
            </div>
          </div>

          @if (keysError()) {
            <p role="alert" class="muted">{{ keysError() }}</p>
          }

          <p class="muted small">
            Reenvuelve las claves privadas con la KEK actual. Antes de continuar, despliega la KEK
            nueva y configura las anteriores en todas las instancias. La operación necesita una
            autenticación reciente y se ejecuta en una sola transacción.
          </p>
          <div class="row gap" style="margin: 10px 0; flex-wrap: wrap">
            <button
              class="btn secondary"
              type="button"
              (click)="rewrapExistingSigningKeys()"
              [disabled]="busy() || rewrapBusy()"
            >
              {{ rewrapBusy() ? 'Reenvolviendo…' : 'Reenvolver claves privadas' }}
            </button>
            @if (keysNotice()) {
              <p role="status" class="muted small">{{ keysNotice() }}</p>
            }
          </div>

          <div class="row gap" style="margin: 10px 0; flex-wrap: wrap">
            <label class="field" style="min-width: 200px">
              <span>Algoritmo</span>
              <select class="select" [(ngModel)]="newKeyAlg" name="newKeyAlg">
                <option value="RS256">RS256</option>
                <option value="ES256">ES256</option>
                <option value="ES384">ES384</option>
                <option value="ES512">ES512</option>
              </select>
            </label>
            <label class="row gap small toggle-label">
              <span>Publicada</span>
              <span class="toggle">
                <input type="checkbox" [(ngModel)]="newKeyPublished" name="newKeyPublished" />
                <span class="toggle-slider"></span>
              </span>
            </label>
            <label class="row gap small toggle-label">
              <span>Activar al crear</span>
              <span class="toggle">
                <input type="checkbox" [(ngModel)]="newKeyActivate" name="newKeyActivate" />
                <span class="toggle-slider"></span>
              </span>
            </label>
          </div>

          @if (keys().length) {
            <div class="keys-table">
              <div class="keys-head">
                <div>KID</div>
                <div>Alg</div>
                <div>Creada</div>
                <div>Publicada</div>
                <div>Activa</div>
              </div>
              @for (k of keys(); track k.kid) {
                <div class="keys-row">
                  <div class="mono" title="{{ k.kid }}">{{ k.kid }}</div>
                  <div>{{ k.alg }}</div>
                  <div class="muted small">{{ k.createdAt | date: 'yyyy-MM-dd HH:mm' }}</div>
                  <div>
                    <button
                      class="toggle key-toggle"
                      type="button"
                      [class.on]="k.published"
                      [disabled]="busy()"
                      (click)="togglePublished(k)"
                    >
                      <span class="toggle-slider"></span>
                    </button>
                  </div>
                  <div>
                    <input
                      type="radio"
                      name="activeKey"
                      [checked]="k.active"
                      [disabled]="busy()"
                      (change)="setActive(k)"
                    />
                  </div>
                </div>
              }
            </div>
          } @else {
            <p class="muted small">No hay claves registradas.</p>
          }
        </div>
      }

      @if (tab() === 'coord') {
        <div class="card-surface section-box">
          <div class="row space">
            <div>
              <h3>Tarjeta de coordenadas (política global)</h3>
              <p class="muted small">
                Afecta a tarjetas nuevas/regeneradas. Las tarjetas ya generadas mantienen su layout
                por versión.
              </p>
            </div>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="loadCoordinatePolicy()"
                [disabled]="busy() || coordPolicyBusy()"
              >
                Recargar
              </button>
              <button
                class="btn primary"
                type="button"
                (click)="saveCoordinatePolicy()"
                [disabled]="busy() || coordPolicyBusy() || !coordPolicy()"
              >
                Guardar
              </button>
            </div>
          </div>

          @if (coordPolicyError()) {
            <p class="muted">{{ coordPolicyError() }}</p>
          }

          @if (coordPolicy(); as p) {
            <div class="grid-two">
              <label class="field">
                <span>Filas</span>
                <input
                  class="input"
                  type="number"
                  min="1"
                  [(ngModel)]="p.rowCount"
                  name="coordRowCount"
                />
              </label>
              <label class="field">
                <span>Columnas</span>
                <input
                  class="input"
                  type="number"
                  min="1"
                  [(ngModel)]="p.colCount"
                  name="coordColCount"
                />
              </label>
              <label class="field">
                <span>Etiquetas de fila</span>
                <input
                  class="input"
                  [(ngModel)]="p.rowLabels"
                  name="coordRowLabels"
                  placeholder="ABCDE"
                />
              </label>
              <label class="field">
                <span>Inicio de columna</span>
                <input
                  class="input"
                  type="number"
                  min="1"
                  [(ngModel)]="p.colStart"
                  name="coordColStart"
                />
              </label>
              <label class="field">
                <span>Longitud del código</span>
                <input
                  class="input"
                  type="number"
                  min="1"
                  [(ngModel)]="p.valueLength"
                  name="coordValueLength"
                />
              </label>
              <label class="field span-two">
                <span>Alfabeto</span>
                <input
                  class="input"
                  [(ngModel)]="p.alphabet"
                  name="coordAlphabet"
                  placeholder="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                />
              </label>
              @if (p.updatedAt) {
                <p class="muted small span-two">
                  Última actualización: {{ p.updatedAt | date: 'yyyy-MM-dd HH:mm' }}
                </p>
              }
            </div>
          } @else {
            <p class="muted small">Cargando política...</p>
          }
        </div>
      }
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
        padding: 32px 24px 48px;
        color: var(--text);
        font-family: var(--sans);
      }
      .wrapper {
        max-width: 1100px;
        margin: 0 auto;
      }
      .header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 16px;
        margin-bottom: 16px;
      }
      .eyebrow {
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--accent);
        font-weight: 700;
        font-size: 0.85rem;
        margin: 0 0 8px 0;
      }
      h1 {
        margin: 0 0 8px 0;
      }
      .muted {
        color: var(--muted);
        margin: 0;
      }
      .muted.small {
        font-size: 0.85rem;
      }
      .row {
        display: flex;
        align-items: center;
      }
      .row.gap {
        gap: 10px;
      }
      .row.space {
        justify-content: space-between;
      }
      .card-surface {
        background: var(--surface);
        border: 1px solid var(--surface-2);
        border-radius: var(--radius);
        padding: 18px;
        box-shadow: var(--shadow);
      }
      .composition-warning {
        margin: 0 0 12px;
        padding: 8px 12px;
        border-left: 4px solid var(--warn);
        background: var(--warn-soft);
        border-radius: 6px;
      }
      .section-box {
        margin-top: 14px;
      }
      .grid-two {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 12px 16px;
        margin-top: 12px;
      }
      .span-two {
        grid-column: 1 / -1;
      }
      .field {
        display: flex;
        flex-direction: column;
        gap: 6px;
      }
      .input {
        width: 100%;
        box-sizing: border-box;
        border-radius: var(--radius);
        border: 1px solid var(--border);
        background: var(--surface);
        color: var(--text);
        padding: 10px 12px;
        outline: none;
      }
      .btn {
        border-radius: var(--radius);
        padding: 10px 14px;
        cursor: pointer;
        border: 1px solid var(--border);
        background: var(--surface);
        color: var(--text);
      }
      .btn.primary {
        background: var(--accent);
        border-color: transparent;
        color: var(--bg);
        font-weight: 700;
      }
      .btn.secondary {
        background: transparent;
      }
      .btn:disabled {
        opacity: 0.6;
        cursor: default;
      }
      .select {
        width: 100%;
        box-sizing: border-box;
        border-radius: var(--radius);
        border: 1px solid var(--border);
        background: var(--surface);
        color: var(--text);
        padding: 10px 12px;
        outline: none;
      }
      .toggle {
        box-sizing: border-box;
        position: relative;
        width: 44px;
        height: 26px;
        border-radius: 999px;
        overflow: hidden;
        background: var(--border);
        border: 1px solid var(--border);
        display: inline-flex;
        align-items: center;
        padding: 2px;
        cursor: pointer;
        appearance: none;
        outline: none;
        transition:
          background 120ms ease,
          border-color 120ms ease;
      }
      .toggle input {
        position: absolute;
        inset: 0;
        width: 100%;
        height: 100%;
        opacity: 0;
        margin: 0;
        cursor: pointer;
      }
      .toggle-slider {
        box-sizing: border-box;
        display: block;
        width: 22px;
        height: 22px;
        border-radius: 50%;
        background: var(--muted);
        transform: translate3d(0, 0, 0);
        transition:
          transform 120ms ease,
          background 120ms ease;
      }
      /* Evita que el ::before global (styles.css) dibuje otro "knob" negro encima */
      .toggle-slider::before {
        content: none;
      }
      .toggle.on .toggle-slider {
        /* 44px track (border-box) => inner 38px (44 - 2*border - 2*padding) => travel 16px (38 - 22) */
        transform: translate3d(16px, 0, 0);
        background: var(--accent);
      }
      .toggle input:checked + .toggle-slider {
        /* 44px track (border-box) => inner 38px (44 - 2*border - 2*padding) => travel 16px (38 - 22) */
        transform: translate3d(16px, 0, 0);
        background: var(--accent);
      }
      .toggle:disabled {
        opacity: 0.6;
        cursor: default;
      }

      /* Keys table: estilo más "switch" (track azul, knob blanco) */
      .key-toggle .toggle-slider {
        background: var(--muted);
        box-shadow: 0 2px 10px rgba(0, 0, 0, 0.35);
      }
      .key-toggle.on {
        background: var(--accent-soft);
        border-color: var(--accent);
      }
      .key-toggle.on .toggle-slider {
        background: var(--accent);
      }
      .toggle:focus-visible {
        outline: 2px solid var(--accent);
        outline-offset: 2px;
      }
      .keys-table {
        margin-top: 10px;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        overflow: hidden;
      }
      .keys-head,
      .keys-row {
        display: grid;
        grid-template-columns: 2.2fr 0.7fr 1.1fr 0.7fr 0.5fr;
        gap: 10px;
        align-items: center;
        padding: 10px 12px;
      }
      .keys-head {
        background: var(--surface);
        font-weight: 700;
        font-size: 0.9rem;
      }
      .keys-row {
        border-top: 1px solid var(--surface-2);
      }
      .mono {
        font-family:
          ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      code {
        font-family:
          ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
        font-size: 0.95em;
      }
      @media (max-width: 900px) {
        .header {
          flex-direction: column;
          align-items: stretch;
        }
        .grid-two {
          grid-template-columns: 1fr;
        }
      }
    `,
  ],
})
export class GlobalSecurityPageComponent {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly route = inject(ActivatedRoute);
  private readonly router = inject(Router);
  readonly tabs = [
    { id: 'access', label: 'Bloqueos y caducidad' },
    { id: 'session', label: 'Sesión y nivel' },
    { id: 'asvs', label: 'ASVS' },
    { id: 'password', label: 'Contraseñas' },
    { id: 'keys', label: 'Claves de firma' },
    { id: 'coord', label: 'Tarjeta de coordenadas' },
  ] as const;
  readonly tab = toSignal(
    this.route.queryParamMap.pipe(
      map((params) => this.tabs.find((t) => t.id === params.get('tab'))?.id ?? 'access'),
    ),
    { initialValue: 'access' as 'access' | 'session' | 'asvs' | 'password' | 'keys' | 'coord' },
  );

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly model = signal<GlobalSecurityPolicyResponse | null>(null);
  readonly generated = signal<string>('');
  readonly keys = signal<KeyResponse[]>([]);
  readonly keysError = signal<string | null>(null);
  readonly keysNotice = signal<string | null>(null);
  readonly rewrapBusy = signal(false);
  readonly coordPolicy = signal<CoordinateCardPolicyResponse | null>(null);
  readonly coordPolicyError = signal<string | null>(null);
  readonly coordPolicyBusy = signal(false);

  newKeyAlg: KeyCreateRequest['alg'] = 'RS256';
  newKeyPublished = true;
  newKeyActivate = false;

  readonly canGenerate = computed(() => !!this.model());

  /** Composition rules switched on; ASVS 5.0.0 6.2.5 asks for none (see asvs-controls.ts). */
  compositionRules(m: GlobalSecurityPolicyResponse): string[] {
    return [
      m.pwdRequireUpper && 'mayúscula',
      m.pwdRequireLower && 'minúscula',
      m.pwdRequireDigit && 'número',
      m.pwdRequireSymbol && 'símbolo',
    ].filter((x): x is string => !!x);
  }

  /** Each section has its own address so it can be shared and reached with "back". */
  selectTab(tab: 'access' | 'session' | 'asvs' | 'password' | 'keys' | 'coord'): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { tab: tab === 'access' ? null : tab },
      queryParamsHandling: 'merge',
    });
  }

  constructor() {
    this.load();
    this.loadKeys();
    this.loadCoordinatePolicy();
  }

  load(): void {
    this.busy.set(true);
    this.error.set(null);
    this.api
      .getGlobalSecurityPolicy()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.model.set(res);
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  /** Turning the mailed code off as a second factor can lock people out: ask first. */
  setEmailMfa(m: { emailMfaEnabled?: boolean }, on: boolean, box: HTMLInputElement): void {
    const ask =
      '¿Dejar de aceptar el código por correo como segundo factor? Quien deba usar MFA y no ' +
      'tenga app autenticadora ni llave de acceso no podrá entrar hasta configurar una. El ' +
      'cambio se aplica al guardar.';
    if (!on && !confirm(ask)) {
      box.checked = true;
      return;
    }
    m.emailMfaEnabled = on;
  }

  save(): void {
    const m = this.model();
    if (!m) return;

    this.busy.set(true);
    this.error.set(null);
    const { guardrails, ...rest } = m;
    const payload: GlobalSecurityPolicyUpdateRequest = {
      ...rest,
      guardAttemptsMin: Number(guardrails.attemptsMin),
      guardAttemptsMax: Number(guardrails.attemptsMax),
      guardLockMinutesMin: Number(guardrails.lockMinutesMin),
      guardLockMinutesMax: Number(guardrails.lockMinutesMax),
      guardMaxAgeDaysCap: Number(guardrails.maxAgeDaysCap),
      guardRequireMfa: guardrails.requireMfa,
    };
    this.api
      .updateGlobalSecurityPolicy(payload)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.model.set(res);
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  loadKeys(): void {
    this.busy.set(true);
    this.keysError.set(null);
    this.api
      .listKeys()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => {
          this.keys.set(list);
          this.busy.set(false);
        },
        error: (err) => {
          this.keysError.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  rewrapExistingSigningKeys(): void {
    if (
      this.busy() ||
      this.rewrapBusy() ||
      !globalThis.confirm(
        'Esta operación recifra de forma transaccional las claves privadas pendientes con la KEK actual. Si no puede abrir alguna clave, no modifica ninguna. ¿Continuar?',
      )
    )
      return;

    this.rewrapBusy.set(true);
    this.keysError.set(null);
    this.keysNotice.set(null);
    this.api
      .rewrapExistingSigningKeys()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: ({ encrypted }) => {
          this.keysNotice.set(
            `Reenvoltura completada: ${encrypted} ${encrypted === 1 ? 'clave recifrada' : 'claves recifradas'}. Conserva las KEK anteriores hasta que el outbox quede vacío.`,
          );
          this.rewrapBusy.set(false);
        },
        error: (err) => {
          this.keysError.set(recoveryError(err));
          this.rewrapBusy.set(false);
        },
      });
  }

  createNewKey(): void {
    this.busy.set(true);
    this.keysError.set(null);
    const payload: KeyCreateRequest = {
      alg: this.newKeyAlg,
      published: this.newKeyPublished,
      activate: this.newKeyActivate,
    };
    this.api
      .createKey(payload)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.loadKeys();
        },
        error: (err) => {
          this.keysError.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  setActive(key: KeyResponse): void {
    if (key.active) return;
    const previous = this.keys();
    this.keys.set(previous.map((k) => ({ ...k, active: k.kid === key.kid })));
    this.busy.set(true);
    this.keysError.set(null);
    this.api
      .setKeyActive(key.kid)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.loadKeys();
        },
        error: (err) => {
          this.keys.set(previous);
          this.keysError.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  togglePublished(key: KeyResponse): void {
    const published = !key.published;
    const previous = this.keys();
    this.keys.set(previous.map((k) => (k.kid === key.kid ? { ...k, published } : k)));
    this.busy.set(true);
    this.keysError.set(null);
    this.api
      .setKeyPublished(key.kid, published)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.loadKeys();
        },
        error: (err) => {
          this.keys.set(previous);
          this.keysError.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  loadCoordinatePolicy(): void {
    this.coordPolicyBusy.set(true);
    this.coordPolicyError.set(null);
    this.api
      .coordinateCardPolicy()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (p) => {
          this.coordPolicy.set({ ...p });
          this.coordPolicyBusy.set(false);
        },
        error: (err) => {
          this.coordPolicyError.set(this.humanize(err));
          this.coordPolicyBusy.set(false);
        },
      });
  }

  saveCoordinatePolicy(): void {
    const p = this.coordPolicy();
    if (!p) return;
    this.coordPolicyBusy.set(true);
    this.coordPolicyError.set(null);

    const payload: CoordinateCardPolicyUpdateRequest = {
      rowCount: p.rowCount,
      colCount: p.colCount,
      rowLabels: p.rowLabels,
      colStart: p.colStart,
      valueLength: p.valueLength,
      alphabet: p.alphabet,
    };

    this.api
      .updateCoordinateCardPolicy(payload)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.coordPolicy.set({ ...res });
          this.coordPolicyBusy.set(false);
        },
        error: (err) => {
          this.coordPolicyError.set(this.humanize(err));
          this.coordPolicyBusy.set(false);
        },
      });
  }

  generateExample(): void {
    const m = this.model();
    if (!m) return;
    this.generated.set(this.generatePassword(m));
  }

  private generatePassword(m: GlobalSecurityPolicyResponse): string {
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const lower = 'abcdefghijklmnopqrstuvwxyz';
    const digits = '0123456789';
    const symbols = m.pwdAllowedSymbols || '!@#$%^&*';

    const required: string[] = [];
    if (m.pwdRequireUpper) required.push(this.pick(upper));
    if (m.pwdRequireLower) required.push(this.pick(lower));
    if (m.pwdRequireDigit) required.push(this.pick(digits));
    if (m.pwdRequireSymbol) required.push(this.pick(symbols));

    let length = Math.max(m.pwdMinLength || 12, 16);
    length = Math.min(length, m.pwdMaxLength || 128);
    length = Math.max(length, required.length);

    const alphabet = [upper, lower, digits, symbols].join('');
    const chars: string[] = [...required];
    while (chars.length < length) chars.push(this.pick(alphabet));
    this.shuffle(chars);
    return chars.join('');
  }

  private pick(chars: string): string {
    const idx = this.randomInt(chars.length);
    return chars.charAt(idx);
  }

  private randomInt(max: number): number {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return arr[0] % max;
  }

  private shuffle(arr: string[]): void {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = this.randomInt(i + 1);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
