"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from collections import Counter

from datetime import datetime, timezone, timedelta

import ipaddress

import json

import re

def _constant(_):
    raise ValueError("قيم الأرقام غير المحدودة أو NaN غير مدعومة.")

def _object_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("أحد كائنات JSON يحوي مفتاحاً مكرراً.")
        out[key] = value
    return out

def _json(text):
    try:
        value = json.loads(text, parse_constant=_constant, object_pairs_hook=_object_pairs)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("المدخل ليس JSON صالحاً أو يتجاوز عمق التداخل المقبول.") from exc
    return _object(value)

def _object(value):
    if not isinstance(value, dict):
        raise ValueError("توقعت كائن JSON.")
    return value

def _list(value):
    if not isinstance(value, list):
        raise ValueError("توقعت مصفوفة JSON.")
    if len(value) > 10000:
        raise ValueError("المصفوفة تتجاوز 10,000 عنصر.")
    return value

def _object_list(value):
    return [_object(item) for item in _list(value)]

def _boolean(value):
    if type(value) is not bool:
        raise ValueError("أحد الحقول المطلوبة يجب أن يكون true أو false.")
    return value

def _bounded_int(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"أحد الحقول ليس عدداً صحيحاً بين {minimum} و{maximum}.")
    return value

def _f(severity, message, fix):
    return {"severity": severity, "message": message, "fix": fix}

class _Review:
    """Keep full finding counts and prioritize severity when viewer output is bounded."""
    _LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3}
    def __init__(self):
        self.findings = []
        self.total = 0
        self.severity_counts = Counter()

    def flag(self, severity, message, fix):
        self.total += 1
        self.severity_counts[severity] += 1
        item = _f(severity, message, fix)
        if len(self.findings) < 60:
            self.findings.append(item)
        else:
            weakest = min(self._LEVELS[f["severity"]] for f in self.findings)
            if self._LEVELS[severity] > weakest:
                for i in range(len(self.findings) - 1, -1, -1):
                    if self._LEVELS[self.findings[i]["severity"]] == weakest:
                        self.findings.pop(i)
                        self.findings.append(item)
                        break

    def result(self, summary, **details):
        return {"summary": summary, "findings": self.findings,
                "details": {"total_findings": self.total, "shown_findings": len(self.findings),
                            "severity_counts": dict(self.severity_counts), **details}}

def _k8s_items(text):
    d = _json(text)
    kind = d.get("kind")
    if not isinstance(kind, str) or not kind:
        raise ValueError("تعريف Kubernetes يحتاج حقل kind نصياً.")
    if kind == "List" or kind in {
        "RoleList", "ClusterRoleList", "RoleBindingList", "ClusterRoleBindingList", "PodList",
        "DeploymentList", "StatefulSetList", "DaemonSetList", "JobList", "CronJobList",
        "ReplicaSetList", "ReplicationControllerList",
    }:
        return _object_list(d.get("items"))
    return [d]

def _pod_spec(d, kind):
    if kind == "Pod":
        return _object(d.get("spec"))
    spec = _object(d.get("spec"))
    if kind == "CronJob":
        spec = _object(_object(spec.get("jobTemplate")).get("spec"))
    return _object(_object(spec.get("template")).get("spec"))

def _workload(text):
    r = _Review()
    analysed = skipped = container_count = 0
    kinds = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet",
             "ReplicationController")
    for i, d in enumerate(_k8s_items(text), 1):
        kind = d.get("kind")
        if kind not in kinds:
            skipped += 1
            continue
        analysed += 1
        pod = _pod_spec(d, kind)
        ctx = _object(pod.get("securityContext", {}))
        for flag in ("hostPID", "hostIPC", "hostNetwork"):
            if flag in pod and _boolean(pod[flag]):
                r.flag("medium", f"التعريف {i}: مفعّل {flag}.", "استخدم عزل Pod الافتراضي إذا ما تحتاج وصول المضيف.")
        for j, v in enumerate(_object_list(pod.get("volumes", [])), 1):
            if "hostPath" in v:
                r.flag("medium", f"التعريف {i}، التخزين {j}: نوع hostPath.",
                       "استخدم تخزيناً معزولاً، وراجع أي استثناء بموافقة الفريق.")
        for key in ("containers", "initContainers", "ephemeralContainers"):
            items = _object_list(pod.get(key, []))
            if key == "containers" and not items:
                raise ValueError("تعريف Pod مدعوم لازم يحوي حاوية رئيسية واحدة على الأقل.")
            for j, c in enumerate(items, 1):
                container_count += 1
                flags = _object(c.get("securityContext", {}))
                label = f"التعريف {i}، {key} رقم {j}"
                if "privileged" in flags and _boolean(flags["privileged"]):
                    r.flag("high", f"{label}: وضع privileged صريح.", "أزل الوضع المميز حسب حاجة الخدمة.")
                if "allowPrivilegeEscalation" in flags and _boolean(flags["allowPrivilegeEscalation"]):
                    r.flag("medium", f"{label}: تصعيد الصلاحيات مسموح صراحة.", "امنع تصعيد الصلاحيات إذا لا تحتاجه.")
                uid = flags.get("runAsUser", ctx.get("runAsUser"))
                if uid is not None and _bounded_int(uid, 0, 4294967295) == 0:
                    r.flag("medium", f"{label}: يعمل بمعرّف المستخدم 0 حسب التصريح.", "حدد مستخدماً غير جذر.")
                caps = _object(flags.get("capabilities", {}))
                added = _list(caps.get("add", []))
                if any(not isinstance(v, str) for v in added):
                    raise ValueError("capabilities.add يجب أن يحوي أسماء نصية.")
                if any(v in ("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE") for v in added):
                    r.flag("medium", f"{label}: أضيفت قدرات نواة مرتفعة التأثير.",
                           "احذف قدرات النواة الزائدة واختبر أقل صلاحية لازمة.")
    if not analysed and skipped:
        raise ValueError("لا توجد أحمال Kubernetes من الأنواع المدعومة.")
    return r.result("مراجعة العزل والصلاحيات المصرّح بها في تعريفات الأحمال.", analysed=analysed,
                    skipped=skipped, containers=container_count, runtime_evaluated=False)

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 2_000_000:
        raise ValueError("النص المدخل غير صالح أو يتجاوز مليوني محرف.")
    return _workload(text)
