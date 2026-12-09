PRODUCT = {'slug': 'pod-boundary-review',
 'name': 'Pod Boundary Review',
 'pitch_ar': 'لصاحب التطبيق أو فريق المنصات: يشير إلى خصائص الأحمال المحفوظة اللي تضعف عزل '
             'الحاويات، قبل ما تنتقل إلى بيئة التشغيل.',
 'mission_ar': 'خدمة تجريبية تتحضر للانتقال إلى عنقود مشترك. افحص تعريفها وحدد أول خيار عزل يحتاج '
               'جواباً قبل اعتماد النشر.',
 'interpret_ar': 'العينة تفعّل privileged للحاوية، وتشغّلها بالمعرّف 0 وتسمح باستعمال شبكة المضيف. '
                 'وضع privileged أول أولوية حسب شدة الأداة.',
 'next_ar': 'اطلب إزالة privileged من تعريف الحاوية وتبرير أي استثناء ضمن مراجعة المنصة.',
 'limit_ar': 'لا يشغّل الصور أو يتصل بالعنقود؛ يراجع حقول JSON الصريحة ولا يقيّم ما ستعدّله سياسات '
             'القبول أو الحالة الفعلية أثناء التشغيل.',
 'target': 'high',
 'group': 'operations',
 'group_ar': 'تشغيل واستجابة أمنية',
 'format_ar': 'JSON محفوظ لـPod أو Deployment/StatefulSet/DaemonSet/Job/CronJob أو List منها.',
 'example': 'examples/k8s-workload.json',
 'command': 'k8s-workload',
 'view_title': 'حدود صلاحيات حمل العمل',
 'view_metrics': [['analysed', 'أحمال راجعتها الأداة'],
                  ['containers', 'حاويات راجعتها الأداة'],
                  ['runtime_evaluated', 'فُحص التشغيل الفعلي']]}
