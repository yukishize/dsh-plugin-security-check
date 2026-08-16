import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useEffect, useState } from 'react';
import css from './SecurityAuditSettingsTab.module.css';
/** Render the read-only externally-mounted plugin security audit. */
export function SecurityAuditSettingsTab({ list, t }) {
    const [request, setRequest] = useState(0);
    const [state, setState] = useState({ status: 'loading' });
    useEffect(() => {
        let current = true;
        void Promise.resolve().then(() => list()).then((snapshot) => { if (current)
            setState({ status: 'ready', snapshot }); }, () => { if (current)
            setState({ status: 'error' }); });
        return () => { current = false; };
    }, [list, request]);
    const retry = () => {
        setState({ status: 'loading' });
        setRequest(value => value + 1);
    };
    return (_jsxs("div", { className: css.section, "aria-busy": state.status === 'loading', children: [state.status === 'loading' ? _jsx("p", { className: css.status, children: t('loading') }) : null, state.status === 'error' ? (_jsxs("div", { className: css.failure, children: [_jsx("p", { role: "alert", children: t('error') }), _jsx("button", { type: "button", onClick: retry, children: t('retry') })] })) : null, state.status === 'ready' ? (state.snapshot.plugins.length === 0
                ? _jsx("p", { className: css.status, children: t('empty') })
                : (_jsx("ul", { className: css.cards, children: state.snapshot.plugins.map((entry) => {
                        const permissions = entry.permissionSurface.length > 0
                            ? entry.permissionSurface.join(', ')
                            : t('none');
                        const findings = entry.findings.length > 0
                            ? entry.findings.map(finding => finding.message).join('；')
                            : t('none');
                        return (_jsxs("li", { className: css.card, "data-risk": entry.riskLevel, children: [_jsxs("div", { className: css.cardHead, children: [_jsx("strong", { className: css.cardTitle, title: entry.moduleName, children: entry.moduleName }), _jsxs("span", { className: css.riskTag, "data-risk": entry.riskLevel, "aria-label": `${t('risk')}: ${entry.riskLevel.toUpperCase()}`, children: [entry.riskLevel.toUpperCase(), " \u00B7 ", entry.score] })] }), entry.description.length > 0
                                    ? _jsx("p", { className: css.description, children: entry.description })
                                    : null, _jsxs("dl", { className: css.details, children: [_jsxs("div", { children: [_jsx("dt", { children: t('permission') }), _jsx("dd", { children: permissions })] }), _jsxs("div", { children: [_jsx("dt", { children: t('findings') }), _jsx("dd", { children: findings })] }), _jsxs("div", { children: [_jsx("dt", { children: t('scan') }), _jsx("dd", { children: entry.scanSource })] })] })] }, entry.entryId));
                    }) }))) : null] }));
}
//# sourceMappingURL=SecurityAuditSettingsTab.js.map