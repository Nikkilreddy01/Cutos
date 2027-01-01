{{- define "cutos.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "cutos.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "cutos.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "cutos.namespace" -}}
{{- if .Values.tenant.enabled -}}
{{- printf "cutos-tenant-%s" .Values.tenant.id | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- .Release.Namespace -}}
{{- end -}}
{{- end -}}

{{- define "cutos.secretName" -}}
{{- if .Values.existingSecret -}}
{{- .Values.existingSecret -}}
{{- else -}}
{{- printf "%s-credentials" (include "cutos.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "cutos.labels" -}}
app.kubernetes.io/name: {{ include "cutos.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: cutos
{{- if .Values.tenant.enabled }}
cutos.io/tenant: {{ .Values.tenant.id | quote }}
{{- end }}
{{- end -}}
