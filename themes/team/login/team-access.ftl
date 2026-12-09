<#-- The access page (AccessPage): people get permissions by joining permission sets, for a
     controller; a refusal for anyone else. Three tabs, each its own address (users, permissions,
     sets). A page of its own, not the login card: the tables need the width. No script: every
     button is a form with the session's token, and each acts on one person or one set.

     The look is @sustenaut/ui's: the class strings below are its components' own (Panel,
     Callout, Tag, Button, Tabs, inputClass, TableField's table, PageHeading), copied from the
     version theme-build/package-lock.json pins, and theme-build/ compiles them with its tokens
     into css/access.css in the image build. The access-* classes and data-* attributes are hooks
     for the tests (tests/stack, dev/prove_team.py), not styles. -->
<#-- @sustenaut/ui v0.1.3 -->
<#assign panel = "flex min-w-0 flex-col gap-3.5 rounded-panel bg-surface px-6 py-5 border border-rule">
<#assign panelTitle = "m-0 font-display text-xl font-extrabold">
<#assign eyebrow = "text-sm text-muted">
<#assign callout = "rounded-control border-l-4 px-3.5 py-2.5">
<#assign tone = {"neutral": "bg-sunken border-rule-strong", "success": "bg-accent-soft border-primary", "warning": "bg-warn-soft border-warn", "danger": "bg-bad-soft border-bad"}>
<#assign tag = "inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-sm">
<#assign tagTone = {"neutral": "bg-sunken", "success": "bg-accent-soft", "warning": "bg-warn-soft", "danger": "bg-bad-soft"}>
<#assign dot = "size-2 rounded-full bg-primary">
<#assign button = "inline-flex cursor-pointer items-center justify-center gap-2 rounded-control border font-bold focus-visible:outline-3 focus-visible:outline-offset-2 focus-visible:outline-accent disabled:cursor-default disabled:opacity-55">
<#assign small = "min-h-9 px-3 text-sm">
<#assign normal = "min-h-11 px-4">
<#assign variant = {"primary": "border-primary bg-primary text-on-primary", "secondary": "border-rule-strong bg-surface text-ink hover:enabled:border-primary", "quiet": "border-transparent bg-transparent text-link hover:enabled:underline", "warning": "border-rule-strong bg-surface text-warn hover:enabled:border-warn"}>
<#assign input = "w-full rounded-control border border-rule-strong bg-ground px-3 py-2.5 text-ink focus-visible:outline-3 focus-visible:outline-offset-1 focus-visible:outline-accent aria-invalid:border-bad">
<#assign label = "flex flex-col gap-1.5 font-bold">
<#assign legend = "mb-1 p-0 font-bold">
<#assign check = "size-5 accent-primary focus-visible:outline-3 focus-visible:outline-offset-2 focus-visible:outline-accent">
<#assign th = "border-b border-rule px-3 py-2.5 text-left text-sm font-semibold whitespace-nowrap text-muted">
<#assign td = "border-b border-rule px-3 py-3 align-top">
<#assign tabLink = "-mb-px inline-flex min-h-11 items-center gap-2 border-0 border-b-3 bg-transparent px-3.5 font-bold whitespace-nowrap no-underline focus-visible:outline-3 focus-visible:outline-offset-1 focus-visible:outline-accent">
<#macro post path user="" set="" permission="" group="" cls="inline">
    <form class="${cls}" method="post" action="${pageUrl}/${path}">
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="tab" value="${tab}">
        <#if user?has_content><input type="hidden" name="user" value="${user}"></#if>
        <#if set?has_content><input type="hidden" name="set" value="${set}"></#if>
        <#if permission?has_content><input type="hidden" name="permission" value="${permission}"></#if>
        <#if group?has_content><input type="hidden" name="group" value="${group}"></#if>
        <#nested>
    </form>
</#macro>
<#-- A Tag with a × that takes it out: one form, one change. -->
<#macro chip hook toneName path user="" set="" permission="" what="" dataSet="" dataPermission="" dataEmail="" dataStatus="" hint="">
    <span class="${hook} ${tag} ${tagTone[toneName]} pr-1"<#if dataSet?has_content> data-set="${dataSet}"</#if><#if dataPermission?has_content> data-permission="${dataPermission}"</#if><#if dataEmail?has_content> data-email="${dataEmail}"</#if><#if dataStatus?has_content> data-status="${dataStatus}"</#if><#if hint?has_content> title="${hint}"</#if>>
        <#nested>
        <@post path user set permission><button class="inline-flex size-6 cursor-pointer items-center justify-center rounded-full border-0 bg-transparent text-muted hover:bg-bad-soft hover:text-bad focus-visible:outline-3 focus-visible:outline-accent" data-action="${path}" title="${msg("accessChipX", what)}" aria-label="${msg("accessChipX", what)}">×</button></@post>
    </span>
</#macro>
<#macro picker path name options user="" set="" permission="" aria="" action="">
    <@post path user set permission "" "inline-flex items-center gap-2">
        <select name="${name}" class="rounded-control border border-rule-strong bg-ground px-2.5 py-1.5 text-sm text-ink focus-visible:outline-3 focus-visible:outline-accent" aria-label="${aria}"><#list options as o><option value="${o.value}">${o.label}</option></#list></select>
        <button class="${button} ${small} ${variant.secondary}" data-action="${action}">${msg("accessAdd")}</button>
    </@post>
</#macro>
<!doctype html>
<html class="access-page" lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <#-- Keycloak's header, no-referrer, would have browsers post Origin: null (AccessPage checks it). -->
    <meta name="referrer" content="same-origin">
    <title>${msg("accessTitle")}</title>
    <link rel="stylesheet" href="${url.resourcesPath}/css/access.css">
</head>
<body>
<main class="mx-auto flex max-w-7xl flex-col gap-6 px-4 py-8 sm:px-6">
    <div class="flex flex-col gap-1.5">
        <div class="flex flex-wrap items-center justify-between gap-4">
            <h1 class="m-0 font-display text-3xl font-extrabold">${msg("accessTitle")}</h1>
            <p class="m-0 text-sm text-muted">${msg("accessSignedInAs", signedInAs)} · <a id="access-sign-out" href="${signOutUrl}">${msg("accessSignOut")}</a></p>
        </div>
    </div>
<#if refused>
    <div id="access-refused" class="${callout} ${tone.warning}" role="alert">${msg("accessRefused", signedInAs)}</div>
<#else>
    <nav class="flex gap-1 overflow-x-auto border-b border-rule" aria-label="${msg("accessTabs")}">
        <#list ["users", "permissions", "sets"] as t>
            <a id="access-tab-${t}" href="${pageUrl}/${t}" class="${tabLink} <#if t == tab>border-primary text-ink<#else>border-transparent text-muted hover:text-ink</#if>"<#if t == tab> aria-current="page"</#if>>${msg("accessTab_" + t)} <span class="${tag} ${tagTone.neutral} text-xs font-semibold">${counts[t]}</span></a>
        </#list>
    </nav>
    <#if done?has_content><div id="access-done" class="${callout} ${tone.success}" role="status">${msg("accessDone_" + done)}</div></#if>

    <#if warnings?has_content>
    <section id="access-warnings" class="flex flex-col gap-2" aria-label="${msg("accessWarnings")}">
        <#list ["nobody", "orphan", "onlyController", "direct", "subgroup", "stray"] as kind>
            <#assign these = warnings?filter(w -> w.kind == kind)>
            <#if these?has_content>
            <#assign red = kind == "nobody" || kind == "orphan">
            <details class="${callout} ${red?then(tone.danger, tone.warning)}" data-warnings="${kind}"<#if red> open</#if>>
                <summary class="cursor-pointer font-bold ${red?then("text-bad", "text-warn")}">${msg("accessWarnCount_" + kind, these?size)}</summary>
                <ul class="m-0 mt-2 flex list-none flex-col gap-2 p-0">
                <#list these as w>
                    <#if kind == "nobody">
                        <li class="access-red flex flex-wrap items-center gap-x-3 gap-y-1" data-kind="nobody" data-set="${w.set}">${msg("accessWarnNobody", w.set)} <a href="${pageUrl}/sets#set-${w.setId}">${msg("accessWarnFix")}</a></li>
                    <#elseif kind == "onlyController">
                        <li class="access-amber flex flex-wrap items-center gap-x-3 gap-y-1" data-kind="onlyController" data-set="${w.set}">${msg("accessWarnOnlyController", w.set)} <a href="${pageUrl}/sets#set-${w.setId}">${msg("accessWarnFix")}</a></li>
                    <#elseif kind == "orphan">
                        <li class="access-red flex flex-wrap items-center gap-x-3 gap-y-1" data-kind="orphan" data-permission="${w.permission}">${msg("accessWarnOrphan", w.name)} <a href="${pageUrl}/permissions">${msg("accessWarnFix")}</a></li>
                    <#elseif kind == "direct">
                        <li class="access-amber flex flex-wrap items-center gap-x-3 gap-y-1" data-kind="direct" data-email="${w.email}" data-permission="${w.permission}">${msg("accessWarnDirect", w.email, w.name)}
                            <@post "adopt" w.user "" w.permission><button class="${button} ${small} ${variant.secondary}" data-action="adopt">${msg("accessAdopt", w.name)}</button></@post></li>
                    <#elseif kind == "subgroup">
                        <li class="access-amber flex flex-wrap items-center gap-x-3 gap-y-1" data-kind="subgroup" data-group="${w.path}">${msg("accessWarnSubgroup", w.path)}
                            <@post "subgroup-move" "" "" "" w.group><button class="${button} ${small} ${variant.secondary}" data-action="subgroup-move">${msg("accessSubgroupMove")}</button></@post></li>
                    <#else>
                        <li class="access-amber" data-kind="stray" data-set="${w.set}">${msg("accessWarnStray", w.set, w.role)}</li>
                    </#if>
                </#list>
                </ul>
            </details>
            </#if>
        </#list>
    </section>
    </#if>

<#if tab == "users">
    <form id="access-invite" class="${panel}" method="post" action="${pageUrl}/invite">
        <h2 class="${panelTitle}">${msg("accessInviteTitle")}</h2>
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="tab" value="users">
        <div class="grid gap-4 md:grid-cols-3">
            <label class="${label}">${msg("accessEmail")} <input class="${input} font-normal" type="email" name="email" required autocomplete="off"></label>
            <label class="${label}">${msg("accessFirstName")} <input class="${input} font-normal" type="text" name="first_name" maxlength="80" autocomplete="off"></label>
            <label class="${label}">${msg("accessLastName")} <input class="${input} font-normal" type="text" name="last_name" maxlength="80" autocomplete="off"></label>
        </div>
        <fieldset class="m-0 flex min-w-0 flex-col gap-1.5 border-0 p-0"><legend class="${legend}">${msg("accessSets")}</legend>
            <div class="flex flex-wrap gap-x-5 gap-y-2"><#list setNames as s><label class="inline-flex items-center gap-2"><input class="${check}" type="checkbox" name="set" value="${s.id}" data-name="${s.name}"> ${s.name}</label></#list></div>
        </fieldset>
        <div class="flex flex-wrap items-center gap-4"><button class="${button} ${normal} ${variant.primary}">${msg("accessInviteSend")}</button><span class="${eyebrow}">${msg("accessInviteHint")}</span></div>
    </form>

    <section class="${panel}">
    <div class="overflow-x-auto">
    <table id="access-users" class="w-full border-collapse">
        <thead><tr>
            <th scope="col" class="${th}">${msg("accessPerson")}</th>
            <th scope="col" class="${th}">${msg("accessStatus")}</th>
            <th scope="col" class="${th}">${msg("accessSets")}</th>
            <th scope="col" class="${th}">${msg("accessActions")}</th>
        </tr></thead>
        <tbody>
        <#list people as person>
            <tr data-email="${person.email}" data-status="${person.status}">
                <th scope="row" class="${td} min-w-56 text-left font-semibold [overflow-wrap:anywhere]">${person.email}<#if person.name?has_content><br><span class="text-sm font-normal text-muted">${person.name}</span></#if>
                    <#if person.controller><br><span class="${tag} ${tagTone.success} mt-1" data-badge="controller" title="${msg("accessControllerNote")}"><span class="${dot}" aria-hidden="true"></span>${msg("accessController")}</span></#if></th>
                <td class="${td}"><span class="${tag} ${tagTone[(person.status == "active")?then("success", (person.status == "invited")?then("warning", "danger"))]}">${msg("access" + person.status?cap_first)}</span><#if person.deleteOn?has_content><br><span class="text-sm text-muted">${msg("accessDeleteOn", person.deleteOn)}</span></#if></td>
                <td class="${td}"><div class="flex flex-col gap-2">
                    <div class="flex flex-wrap gap-1.5">
                    <#list person.sets as s><@chip "access-chip" "neutral" "leave" person.id s.id "" s.name s.name>${s.name}</@chip></#list>
                    <#list person.direct as d><span class="access-chip ${tag} ${tagTone.warning}" data-direct="${d.label}" title="${msg("accessDirectNote")}">${d.label}!</span></#list>
                    </div>
                    <#if person.status != "removed" && person.joinable?has_content>
                        <@picker "join" "set" person.joinable?map(s -> {"value": s.id, "label": s.name}) person.id "" "" msg("accessJoinPick", person.email) "join"/>
                    </#if>
                </div></td>
                <td class="${td}"><div class="flex flex-wrap gap-2">
                    <#if person.status == "removed">
                        <@post "restore" person.id><button class="${button} ${small} ${variant.secondary}" data-action="restore">${msg("accessPutBack")}</button></@post>
                    <#else>
                        <@post "resend" person.id><button class="${button} ${small} ${variant.secondary}" data-action="resend">${msg("accessResend")}</button></@post>
                        <#if person.id != me><@post "remove" person.id><button class="${button} ${small} ${variant.warning}" data-action="remove" title="${msg("accessRemovePersonHint")}">${msg("accessRemovePerson")}</button></@post></#if>
                    </#if>
                </div>
                <details class="mt-2 text-sm text-muted" data-history="${person.email}"><summary class="cursor-pointer">${msg("accessHistory")}</summary>
                <#if person.history?has_content>
                    <ul class="mt-1 mb-2 list-disc pl-5"><#list person.history as line><li>${line.when}: ${line.what} (${line.by})</li></#list></ul>
                <#else><p class="m-0 mt-1">${msg("accessNoHistory")}</p></#if>
                </details></td>
            </tr>
        </#list>
        </tbody>
    </table>
    </div>
    </section>

    <section id="access-registrants" class="${panel}">
        <h2 class="${panelTitle}">${msg("accessRegistrants")}</h2>
        <p class="m-0 ${eyebrow}">${msg("accessRegistrantsNote")}</p>
        <ul class="m-0 list-none p-0"><#list registrants as person><li>${person.email}</li></#list></ul>
    </section>

<#elseif tab == "permissions">
    <form id="access-add-permission" class="${panel}" method="post" action="${pageUrl}/permission-add">
        <h2 class="${panelTitle}">${msg("accessAddPermissionTitle")}</h2>
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="tab" value="permissions">
        <div class="grid gap-4 md:grid-cols-3">
            <#if domains?size == 1><input type="hidden" name="domain" value="${domains[0]}">
            <#else><label class="${label}">${msg("accessDomain")} <select class="${input} font-normal" name="domain"><#list domains as domain><option>${domain}</option></#list></select></label></#if>
            <label class="${label}">${msg("accessPermissionName")} <input class="${input} font-normal" type="text" name="name" required maxlength="64" pattern="[a-z][a-z0-9\-]*(:[a-z][a-z0-9\-]*)?" autocomplete="off"></label>
            <label class="${label} md:col-span-2">${msg("accessDescription")} <input class="${input} font-normal" type="text" name="description" maxlength="200" autocomplete="off"></label>
        </div>
        <fieldset class="m-0 flex min-w-0 flex-col gap-1.5 border-0 p-0"><legend class="${legend}">${msg("accessSets")}</legend>
            <div class="flex flex-wrap gap-x-5 gap-y-2">
                <label class="inline-flex items-center gap-2 font-semibold"><input class="${check}" type="checkbox" name="own" checked> ${msg("accessOwnSet")}</label>
                <#list setNames as s><label class="inline-flex items-center gap-2"><input class="${check}" type="checkbox" name="set" value="${s.id}" data-name="${s.name}"> ${s.name}</label></#list>
            </div>
        </fieldset>
        <div class="flex flex-wrap items-center gap-4"><button class="${button} ${normal} ${variant.primary}">${msg("accessAddPermissionSend")}</button><span class="${eyebrow}">${msg("accessAddPermissionHint")}</span></div>
    </form>

    <section class="${panel}">
    <div class="overflow-x-auto">
    <table id="access-permissions" class="w-full border-collapse">
        <thead><tr>
            <th scope="col" class="${th}">${msg("accessPermission")}</th>
            <th scope="col" class="${th}">${msg("accessDescription")}</th>
            <th scope="col" class="${th}">${msg("accessSource")}</th>
            <th scope="col" class="${th}">${msg("accessSets")}</th>
        </tr></thead>
        <tbody>
        <#list permissions as p>
            <tr data-permission="${p.key}" data-source="${p.source}">
                <th scope="row" class="${td} text-left font-semibold">${p.label}<br><span class="text-sm font-normal text-muted">${p.domain}</span></th>
                <td class="${td} min-w-72"><#if p.source == "need">${p.description}<br><span class="text-sm text-muted">${msg("accessDescribedByCode")}</span>
                    <#else><@post "permission-describe" "" "" p.key "" "flex items-center gap-2"><input class="${input} py-1.5" type="text" name="description" value="${p.description}" maxlength="200" aria-label="${msg("accessDescriptionOf", p.label)}"><button class="${button} ${small} ${variant.secondary}" data-action="describe">${msg("accessSave")}</button></@post></#if></td>
                <td class="${td}"><span class="access-source ${tag} ${(p.source == "page")?then(tagTone.warning, tagTone.neutral)}" data-source="${p.source}">${msg("accessSource_" + p.source)}</span></td>
                <td class="${td}"><div class="flex flex-col gap-2">
                    <div class="flex flex-wrap gap-1.5">
                    <#list p.sets as s><@chip "access-chip" "neutral" "permission-leave" "" s.id p.key s.name s.name>${s.name}</@chip></#list>
                    </div>
                    <#if p.addable?has_content>
                        <@picker "permission-join" "set" p.addable?map(s -> {"value": s.id, "label": s.name}) "" "" p.key msg("accessPermissionPick", p.label) "permission-join"/>
                    </#if>
                </div></td>
            </tr>
        </#list>
        </tbody>
    </table>
    </div>
    </section>

<#else>
    <form id="access-new-set" class="${panel}" method="post" action="${pageUrl}/set-new">
        <h2 class="${panelTitle}">${msg("accessNewSetTitle")}</h2>
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="tab" value="sets">
        <div class="grid gap-4 md:grid-cols-3">
            <label class="${label}">${msg("accessSetName")} <input class="${input} font-normal" type="text" name="name" required maxlength="64" pattern="[a-z][a-z0-9\-]*(:[a-z][a-z0-9\-]*)?" autocomplete="off"></label>
            <label class="${label}">${msg("accessDescription")} <input class="${input} font-normal" type="text" name="description" required maxlength="200" autocomplete="off"></label>
            <label class="${label}">${msg("accessFirstPerson")} <select class="${input} font-normal" name="user"><option value="">—</option><#list candidates as u><option value="${u.id}">${u.email}</option></#list></select></label>
        </div>
        <fieldset class="m-0 flex min-w-0 flex-col gap-1.5 border-0 p-0"><legend class="${legend}">${msg("accessPermissions")}</legend>
            <div class="flex flex-wrap gap-x-5 gap-y-2"><#list allPermissions as p><label class="inline-flex items-center gap-2"><input class="${check}" type="checkbox" name="permission" value="${p.key}"> ${p.label}</label></#list></div>
        </fieldset>
        <div class="flex flex-wrap items-center gap-4"><button class="${button} ${normal} ${variant.primary}">${msg("accessNewSetSend")}</button><span class="${eyebrow}">${msg("accessNewSetHint", maxSets)}</span></div>
    </form>

    <section id="access-sets" class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
    <#list sets as s>
        <article class="${panel}<#if s.warning == "nobody"> border-2 border-bad<#elseif s.warning == "onlyController"> border-2 border-warn</#if>" id="set-${s.id}" data-set="${s.name}" data-warning="${s.warning}">
            <div class="flex flex-wrap items-baseline justify-between gap-4">
                <span class="${eyebrow}">${msg("accessSetCounts", s.permissions?size, s.people?size)}</span>
                <#if s.warning == "nobody"><span class="${tag} ${tagTone.danger} font-bold text-bad">${msg("accessMarkNobody")}</span>
                <#elseif s.warning == "onlyController"><span class="${tag} ${tagTone.warning} font-bold text-warn">${msg("accessMarkOnlyController")}</span></#if>
            </div>
            <h2 class="${panelTitle}">${s.name}</h2>
            <p class="m-0 text-muted">${s.description}</p>
            <div class="flex flex-col gap-2">
                <h3 class="m-0 text-sm font-bold text-muted">${msg("accessPermissions")}</h3>
                <div class="flex flex-wrap gap-1.5"><#list s.permissions as p><@chip "access-chip" "neutral" "permission-leave" "" s.id p.key p.label "" p.key "" "" p.domain>${p.label}</@chip></#list></div>
                <#if s.addablePermissions?has_content>
                    <@picker "permission-join" "permission" s.addablePermissions?map(p -> {"value": p.key, "label": p.label}) "" s.id "" msg("accessSetPermissionPick", s.name) "permission-join"/>
                </#if>
            </div>
            <div class="flex flex-col gap-2">
                <h3 class="m-0 text-sm font-bold text-muted">${msg("accessPeople")}</h3>
                <div class="flex flex-wrap gap-1.5"><#list s.people as u><@chip "access-chip access-person access-${u.status}" (u.status == "active")?then("success", (u.status == "invited")?then("warning", "neutral")) "leave" u.id s.id "" u.email "" "" u.email u.status>${u.email}<#if u.controller> <span class="${tag} ${tagTone.success} py-0 text-xs">${msg("accessController")}</span></#if></@chip></#list></div>
                <#if s.addablePeople?has_content>
                    <@picker "join" "user" s.addablePeople?map(u -> {"value": u.id, "label": u.email}) "" s.id "" msg("accessSetPersonPick", s.name) "join"/>
                </#if>
            </div>
            <details class="border-t border-rule pt-3"><summary class="cursor-pointer text-sm font-bold text-link">${msg("accessEditSet")}</summary>
                <div class="mt-3 flex flex-col gap-3">
                <@post "set-edit" "" s.id "" "" "flex flex-col gap-3">
                    <label class="${label}">${msg("accessSetName")} <input class="${input} font-normal" type="text" name="name" value="${s.name}" required maxlength="64"></label>
                    <label class="${label}">${msg("accessDescription")} <input class="${input} font-normal" type="text" name="description" value="${s.description}" required maxlength="200"></label>
                    <div><button class="${button} ${small} ${variant.primary}" data-action="set-edit">${msg("accessSave")}</button></div>
                </@post>
                <@post "set-delete" "" s.id><button class="${button} ${small} ${variant.warning}" data-action="set-delete">${msg("accessDeleteSet")}</button></@post>
                </div>
            </details>
        </article>
    </#list>
    </section>
</#if>
</#if>
</main>
</body>
</html>
