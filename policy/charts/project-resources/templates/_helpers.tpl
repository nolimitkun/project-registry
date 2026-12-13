{{/* the Secret with a project's credentials */}}
{{- define "project-resources.secret" -}}{{ . }}-project-resources{{- end }}
{{/* env var prefix of a project's credentials in a Job: P<index>_ */}}
{{- define "project-resources.prefix" -}}P{{ . }}_{{- end }}
