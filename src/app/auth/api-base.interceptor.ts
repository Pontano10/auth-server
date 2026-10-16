import { HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { PORTAL_CONFIG } from './portal-config';

export const apiBaseInterceptor: HttpInterceptorFn = (request, next) => {
  if (/^[a-z][a-z\d+.-]*:/i.test(request.url) || request.url.startsWith('//')) return next(request);
  const config = inject(PORTAL_CONFIG);
  return next(request.clone({ url: `${config.apiBase}/${request.url.replace(/^\/+/, '')}` }));
};
