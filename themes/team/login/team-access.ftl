<#-- The access page (AccessPage): people get permissions by joining permission sets, for a
     controller; a refusal for anyone else. Three tabs, each its own address (users, permissions,
     sets). A page of its own, not the login card: the tables need the width. No script: every
     button is a form with the session's token, and each acts on one person or one set. -->
<#macro post path user="" set="" permission="" group="" cls="access-inline">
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
<!doctype html>
<html class="login-pf access-page" lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <#-- Keycloak's header, no-referrer, would have browsers post Origin: null (AccessPage checks it). -->
    <meta name="referrer" content="same-origin">
    <title>${msg("accessTitle")}</title>
    <link rel="stylesheet" href="${url.resourcesPath}/css/sustenaut.css">
    <link rel="stylesheet" href="${url.resourcesPath}/css/team-access.css">
</head>
<body>
<main class="access-main">
    <header class="access-header">
        <h1>${msg("accessTitle")}</h1>
        <p>${msg("accessSignedInAs", signedInAs)} · <a id="access-sign-out" href="${signOutUrl}">${msg("accessSignOut")}</a></p>
    </header>
<#if refused>
    <p id="access-refused">${msg("accessRefused", signedInAs)}</p>
<#else>
    <nav class="access-tabs" aria-label="${msg("accessTabs")}">
        <#list ["users", "permissions", "sets"] as t>
            <a id="access-tab-${t}" href="${pageUrl}/${t}"<#if t == tab> aria-current="page"</#if>>${msg("accessTab_" + t)} <span class="access-count">${counts[t]}</span></a>
        </#list>
    </nav>
    <#if done?has_content><p id="access-done" role="status">${msg("accessDone_" + done)}</p></#if>

    <#if warnings?has_content>
    <section id="access-warnings" aria-label="${msg("accessWarnings")}">
        <ul>
        <#list warnings as w>
            <#if w.kind == "nobody">
                <li class="access-warning access-red" data-kind="nobody" data-set="${w.set}">${msg("accessWarnNobody", w.set)} <a href="${pageUrl}/sets#set-${w.setId}">${msg("accessWarnFix")}</a></li>
            <#elseif w.kind == "onlyController">
                <li class="access-warning access-amber" data-kind="onlyController" data-set="${w.set}">${msg("accessWarnOnlyController", w.set)} <a href="${pageUrl}/sets#set-${w.setId}">${msg("accessWarnFix")}</a></li>
            <#elseif w.kind == "orphan">
                <li class="access-warning access-red" data-kind="orphan" data-permission="${w.permission}">${msg("accessWarnOrphan", w.name)} <a href="${pageUrl}/permissions">${msg("accessWarnFix")}</a></li>
            <#elseif w.kind == "direct">
                <li class="access-warning access-amber" data-kind="direct" data-email="${w.email}" data-permission="${w.permission}">${msg("accessWarnDirect", w.email, w.name)}
                    <@post "adopt" w.user "" w.permission><button class="access-button" data-action="adopt">${msg("accessAdopt", w.name)}</button></@post></li>
            <#elseif w.kind == "subgroup">
                <li class="access-warning access-amber" data-kind="subgroup" data-group="${w.path}">${msg("accessWarnSubgroup", w.path)}
                    <@post "subgroup-move" "" "" "" w.group><button class="access-button" data-action="subgroup-move">${msg("accessSubgroupMove")}</button></@post></li>
            <#elseif w.kind == "stray">
                <li class="access-warning access-amber" data-kind="stray" data-set="${w.set}">${msg("accessWarnStray", w.set, w.role)}</li>
            </#if>
        </#list>
        </ul>
    </section>
    </#if>

<#if tab == "users">
    <div class="access-scroll">
    <table id="access-users" class="access-table">
        <thead><tr>
            <th scope="col">${msg("accessPerson")}</th>
            <th scope="col">${msg("accessStatus")}</th>
            <th scope="col">${msg("accessSets")}</th>
            <th scope="col">${msg("accessActions")}</th>
        </tr></thead>
        <tbody>
        <#list people as person>
            <tr data-email="${person.email}" data-status="${person.status}">
                <th scope="row">${person.email}<#if person.name?has_content><br><span class="access-name">${person.name}</span></#if>
                    <#if person.controller><br><span class="access-badge" data-badge="controller" title="${msg("accessControllerNote")}">${msg("accessController")}</span></#if></th>
                <td><span class="access-status access-${person.status}">${msg("access" + person.status?cap_first)}</span><#if person.deleteOn?has_content><br><span class="access-name">${msg("accessDeleteOn", person.deleteOn)}</span></#if></td>
                <td>
                    <#list person.sets as s><span class="access-chip" data-set="${s.name}">${s.name}<@post "leave" person.id s.id><button class="access-x" data-action="leave" data-set="${s.name}" title="${msg("accessLeave", person.email, s.name)}" aria-label="${msg("accessLeave", person.email, s.name)}">×</button></@post></span></#list>
                    <#list person.direct as d><span class="access-chip access-chip-warn" data-direct="${d.label}" title="${msg("accessDirectNote")}">${d.label}!</span></#list>
                    <#if person.status != "removed" && person.joinable?has_content>
                        <@post "join" person.id "" "" "" "access-inline access-picker"><select name="set" aria-label="${msg("accessJoinPick", person.email)}"><#list person.joinable as s><option value="${s.id}">${s.name}</option></#list></select><button class="access-button" data-action="join">${msg("accessJoin")}</button></@post>
                    </#if>
                </td>
                <td><div class="access-actions">
                    <#if person.status == "removed">
                        <@post "restore" person.id><button class="access-button" data-action="restore">${msg("accessPutBack")}</button></@post>
                    <#else>
                        <@post "resend" person.id><button class="access-button" data-action="resend">${msg("accessResend")}</button></@post>
                        <#if person.id != me><@post "remove" person.id><button class="access-button access-danger" data-action="remove" title="${msg("accessRemovePersonHint")}">${msg("accessRemovePerson")}</button></@post></#if>
                    </#if>
                </div>
                <details data-history="${person.email}"><summary>${msg("accessHistory")}</summary>
                <#if person.history?has_content>
                    <ul><#list person.history as line><li>${line.when}: ${line.what} (${line.by})</li></#list></ul>
                <#else><p>${msg("accessNoHistory")}</p></#if>
                </details></td>
            </tr>
        </#list>
        </tbody>
    </table>
    </div>

    <section class="access-forms">
    <form id="access-invite" class="access-form" method="post" action="${pageUrl}/invite">
        <h2>${msg("accessInviteTitle")}</h2>
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="tab" value="users">
        <label>${msg("accessEmail")} <input type="email" name="email" required autocomplete="off"></label>
        <label>${msg("accessFirstName")} <input type="text" name="first_name" maxlength="80" autocomplete="off"></label>
        <label>${msg("accessLastName")} <input type="text" name="last_name" maxlength="80" autocomplete="off"></label>
        <fieldset><legend>${msg("accessSets")}</legend><#list setNames as s><label class="access-check"><input type="checkbox" name="set" value="${s.id}" data-name="${s.name}"> ${s.name}</label></#list></fieldset>
        <button class="access-button">${msg("accessInviteSend")}</button>
        <p class="access-name">${msg("accessInviteHint")}</p>
    </form>
    </section>

    <section id="access-registrants">
        <h2>${msg("accessRegistrants")}</h2>
        <p class="access-name">${msg("accessRegistrantsNote")}</p>
        <ul><#list registrants as person><li>${person.email}</li></#list></ul>
    </section>

<#elseif tab == "permissions">
    <div class="access-scroll">
    <table id="access-permissions" class="access-table">
        <thead><tr>
            <th scope="col">${msg("accessPermission")}</th>
            <th scope="col">${msg("accessDescription")}</th>
            <th scope="col">${msg("accessSource")}</th>
            <th scope="col">${msg("accessSets")}</th>
        </tr></thead>
        <tbody>
        <#list permissions as p>
            <tr data-permission="${p.key}" data-source="${p.source}">
                <th scope="row">${p.label}<br><span class="access-name">${p.domain}</span></th>
                <td><#if p.source == "need">${p.description}<br><span class="access-name">${msg("accessDescribedByCode")}</span>
                    <#else><@post "permission-describe" "" "" p.key "" "access-inline access-describe"><input type="text" name="description" value="${p.description}" maxlength="200" aria-label="${msg("accessDescriptionOf", p.label)}"><button class="access-button" data-action="describe">${msg("accessSave")}</button></@post></#if></td>
                <td><span class="access-source" data-source="${p.source}">${msg("accessSource_" + p.source)}</span></td>
                <td>
                    <#list p.sets as s><span class="access-chip" data-set="${s.name}">${s.name}<@post "permission-leave" "" s.id p.key><button class="access-x" data-action="permission-leave" data-set="${s.name}" title="${msg("accessPermissionLeave", p.label, s.name)}" aria-label="${msg("accessPermissionLeave", p.label, s.name)}">×</button></@post></span></#list>
                    <#if p.addable?has_content>
                        <@post "permission-join" "" "" p.key "" "access-inline access-picker"><select name="set" aria-label="${msg("accessPermissionPick", p.label)}"><#list p.addable as s><option value="${s.id}">${s.name}</option></#list></select><button class="access-button" data-action="permission-join">${msg("accessAddToSet")}</button></@post>
                    </#if>
                </td>
            </tr>
        </#list>
        </tbody>
    </table>
    </div>

    <section class="access-forms">
    <form id="access-add-permission" class="access-form" method="post" action="${pageUrl}/permission-add">
        <h2>${msg("accessAddPermissionTitle")}</h2>
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="tab" value="permissions">
        <#if domains?size == 1><input type="hidden" name="domain" value="${domains[0]}">
        <#else><label>${msg("accessDomain")} <select name="domain"><#list domains as domain><option>${domain}</option></#list></select></label></#if>
        <label>${msg("accessPermissionName")} <input type="text" name="name" required maxlength="64" pattern="[a-z][a-z0-9\-]*(:[a-z][a-z0-9\-]*)?" autocomplete="off"></label>
        <label>${msg("accessDescription")} <input type="text" name="description" maxlength="200" autocomplete="off"></label>
        <fieldset><legend>${msg("accessSets")}</legend>
            <label class="access-check"><input type="checkbox" name="own" checked> ${msg("accessOwnSet")}</label>
            <#list setNames as s><label class="access-check"><input type="checkbox" name="set" value="${s.id}" data-name="${s.name}"> ${s.name}</label></#list></fieldset>
        <button class="access-button">${msg("accessAddPermissionSend")}</button>
        <p class="access-name">${msg("accessAddPermissionHint")}</p>
    </form>
    </section>

<#else>
    <section id="access-sets" class="access-cards">
    <#list sets as s>
        <article class="access-card<#if s.warning?has_content> access-card-${s.warning}</#if>" id="set-${s.id}" data-set="${s.name}" data-warning="${s.warning}">
            <h2>${s.name}</h2>
            <p class="access-name">${s.description}</p>
            <#if s.warning == "nobody"><p class="access-mark access-red">${msg("accessMarkNobody")}</p>
            <#elseif s.warning == "onlyController"><p class="access-mark access-amber">${msg("accessMarkOnlyController")}</p></#if>
            <h3>${msg("accessPermissions")}</h3>
            <p><#list s.permissions as p><span class="access-chip" data-permission="${p.key}" title="${p.domain}">${p.label}<@post "permission-leave" "" s.id p.key><button class="access-x" data-action="permission-leave" title="${msg("accessPermissionLeave", p.label, s.name)}" aria-label="${msg("accessPermissionLeave", p.label, s.name)}">×</button></@post></span></#list></p>
            <#if s.addablePermissions?has_content>
                <@post "permission-join" "" s.id "" "" "access-inline access-picker"><select name="permission" aria-label="${msg("accessSetPermissionPick", s.name)}"><#list s.addablePermissions as p><option value="${p.key}">${p.label}</option></#list></select><button class="access-button" data-action="permission-join">${msg("accessAdd")}</button></@post>
            </#if>
            <h3>${msg("accessPeople")}</h3>
            <p><#list s.people as u><span class="access-chip access-person access-${u.status}" data-email="${u.email}" data-status="${u.status}">${u.email}<#if u.controller> <span class="access-badge">${msg("accessController")}</span></#if><@post "leave" u.id s.id><button class="access-x" data-action="leave" title="${msg("accessLeave", u.email, s.name)}" aria-label="${msg("accessLeave", u.email, s.name)}">×</button></@post></span></#list></p>
            <#if s.addablePeople?has_content>
                <@post "join" "" s.id "" "" "access-inline access-picker"><select name="user" aria-label="${msg("accessSetPersonPick", s.name)}"><#list s.addablePeople as u><option value="${u.id}">${u.email}</option></#list></select><button class="access-button" data-action="join">${msg("accessAdd")}</button></@post>
            </#if>
            <details><summary>${msg("accessEditSet")}</summary>
                <@post "set-edit" "" s.id "" "" "access-form access-edit">
                    <label>${msg("accessSetName")} <input type="text" name="name" value="${s.name}" required maxlength="64"></label>
                    <label>${msg("accessDescription")} <input type="text" name="description" value="${s.description}" required maxlength="200"></label>
                    <button class="access-button" data-action="set-edit">${msg("accessSave")}</button>
                </@post>
                <@post "set-delete" "" s.id><button class="access-button access-danger" data-action="set-delete">${msg("accessDeleteSet")}</button></@post>
            </details>
        </article>
    </#list>
    </section>

    <section class="access-forms">
    <form id="access-new-set" class="access-form" method="post" action="${pageUrl}/set-new">
        <h2>${msg("accessNewSetTitle")}</h2>
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="hidden" name="tab" value="sets">
        <label>${msg("accessSetName")} <input type="text" name="name" required maxlength="64" pattern="[a-z][a-z0-9\-]*(:[a-z][a-z0-9\-]*)?" autocomplete="off"></label>
        <label>${msg("accessDescription")} <input type="text" name="description" required maxlength="200" autocomplete="off"></label>
        <fieldset><legend>${msg("accessPermissions")}</legend><#list allPermissions as p><label class="access-check"><input type="checkbox" name="permission" value="${p.key}"> ${p.label}</label></#list></fieldset>
        <label>${msg("accessFirstPerson")} <select name="user"><option value="">—</option><#list candidates as u><option value="${u.id}">${u.email}</option></#list></select></label>
        <button class="access-button">${msg("accessNewSetSend")}</button>
        <p class="access-name">${msg("accessNewSetHint", maxSets)}</p>
    </form>
    </section>
</#if>
</#if>
</main>
</body>
</html>
